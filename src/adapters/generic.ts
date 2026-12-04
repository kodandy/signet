import { existsSync, mkdirSync, openSync, readSync, writeSync, closeSync, fstatSync, statSync, unlinkSync, renameSync, constants } from "node:fs";
import { join } from "node:path";
import type { Scope } from "../policy/scope";

/**
 * Generic adapter
 * PATH差し替え + 環境変数プロキシで汎用エージェントに対応
 *
 * 仕組み:
 *   1. ~/.signet/bin/ にラッパースクリプトを生成
 *   2. PATHの先頭に~/.signet/bin/を追加
 *   3. ラッパーがsignet evalを通してから実コマンドを実行（判定は監査ログに残る）
 */
/**
 * The wrapper script needs these commands to run at all: its shebang resolves 'bash' on PATH,
 * it calls 'signet', and signet runs on 'node'. A wrapper written for one of them would call
 * itself without end, so none is generated.
 */
const WRAPPER_NEEDS = ["bash", "node", "signet"];
const WRAPPER_MARKER = "# signet wrapper for ";

/** Compared without letter case: on a case-insensitive filesystem 'Bash' is the file 'bash'. */
function wrapperNeeds(name: string): boolean {
  return WRAPPER_NEEDS.includes(name.toLowerCase());
}

/** The marker is on the second line of a wrapper, well inside this many bytes. */
const WRAPPER_HEAD_BYTES = 512;

function errorCode(err: unknown): string {
  return String((err as { code?: unknown }).code);
}

/**
 * Whether the file is a script this adapter wrote: the marker is on its second line.
 * "unknown" is a file that is there but cannot be read. Only the head of the file is read,
 * and it is opened without blocking, so a large file or a FIFO costs nothing.
 */
function isSignetWrapper(path: string): "yes" | "no" | "unknown" {
  let fd: number;
  try {
    if (!statSync(path).isFile()) return "no";
    fd = openSync(path, constants.O_RDONLY | constants.O_NONBLOCK);
  } catch (err) {
    return errorCode(err) === "ENOENT" || errorCode(err) === "ENOTDIR" ? "no" : "unknown";
  }
  try {
    if (!fstatSync(fd).isFile()) return "no";
    const head = Buffer.alloc(WRAPPER_HEAD_BYTES);
    const length = readSync(fd, head, 0, WRAPPER_HEAD_BYTES, 0);
    const second = head.toString("utf-8", 0, length).split("\n", 2)[1];
    return second?.startsWith(WRAPPER_MARKER) ? "yes" : "no";
  } catch {
    return "unknown";
  } finally {
    closeSync(fd);
  }
}

/**
 * An earlier version wrote wrappers for the commands the wrapper needs. Left in place, such a
 * wrapper is what the other wrappers' shebang or their 'signet' call resolves to, and they
 * never finish. They are removed here; a file that cannot be read is left and reported, since
 * it may be one of them.
 */
export function removeStaleWrappers(binDir: string): { removed: string[]; unchecked: string[] } {
  const removed: string[] = [];
  const unchecked: string[] = [];
  for (const name of WRAPPER_NEEDS) {
    const stale = join(binDir, name);
    const found = isSignetWrapper(stale);
    if (found === "unknown") unchecked.push(name);
    if (found !== "yes") continue;
    try {
      unlinkSync(stale);
      removed.push(name);
    } catch (err) {
      // Another 'adapt generic' running at the same time removed it first.
      if (errorCode(err) !== "ENOENT") throw err;
    }
  }
  return { removed, unchecked };
}

function commandNames(scope: Scope): string[] {
  const names: string[] = [];
  // shell.deny + shell.ask で指定されたコマンドのベース名を抽出
  for (const pattern of [...(scope.shell?.deny ?? []), ...(scope.shell?.ask ?? [])]) {
    // パターンの最初のワード = コマンド名
    const cmdName = pattern.split(" ")[0];
    if (!cmdName || cmdName === "*") continue;
    // コマンド名はファイル名とスクリプト本文に入る。パス区切りやシェルの特殊文字を含むものは生成しない
    if (!/^[A-Za-z0-9][A-Za-z0-9._+-]*$/.test(cmdName)) continue;
    if (!names.includes(cmdName)) names.push(cmdName);
  }
  return names;
}

/** Commands named in shell.deny / shell.ask that get no wrapper because the wrapper needs them. */
export function listUnwrappable(scope: Scope): string[] {
  return commandNames(scope).filter(wrapperNeeds).sort();
}

export function generateWrappers(
  scope: Scope,
  binDir: string,
): string[] {
  if (!existsSync(binDir)) {
    mkdirSync(binDir, { recursive: true, mode: 0o700 });
  }

  removeStaleWrappers(binDir);

  const wrappedCommands: string[] = [];

  for (const cmdName of commandNames(scope)) {
    if (wrapperNeeds(cmdName)) continue;
    writeWrapper(join(binDir, cmdName), generateWrapperScript(cmdName));
    wrappedCommands.push(cmdName);
  }

  return wrappedCommands;
}

/**
 * The script is written to a new file beside its place and renamed over it. Writing to the
 * path itself would follow a symlink left there and overwrite its target; a rename replaces
 * the link, and two runs at once each leave a whole file.
 */
function writeWrapper(path: string, script: string): void {
  const draft = `${path}.${process.pid}.tmp`;
  // "wx" fails on a file that is already there; that file is someone else's and is left alone.
  const fd = openSync(draft, "wx", 0o755);
  // From here the draft is this run's own: a write that fails part way must not leave it behind.
  try {
    try {
      const bytes = Buffer.from(script, "utf-8");
      let done = 0;
      while (done < bytes.length) {
        done += writeSync(fd, bytes, done, bytes.length - done);
      }
    } finally {
      closeSync(fd);
    }
    renameSync(draft, path);
  } catch (err) {
    try {
      unlinkSync(draft);
    } catch {
      // already gone
    }
    throw err;
  }
}

function generateWrapperScript(cmdName: string): string {
  return `#!/usr/bin/env bash
${WRAPPER_MARKER}${cmdName}
# Intercepts command execution for policy checking

# The caller's environment can turn shell options on (SHELLOPTS): tracing would print every
# value below unreplaced, and allexport would hand the LC_ALL set here to the real command.
set +axv

# The script works on bytes. In a multibyte locale bash 3.2 adds a byte of its own (0x01) after
# some characters when it joins or prints text, splits an argument in two, and takes minutes
# over a long one; then the line that is evaluated is not the command that runs. The caller's
# LC_ALL is put back for the real command at the end.
LC_ALL_WAS_SET="\${LC_ALL+x}"
LC_ALL_SAVED="\${LC_ALL:-}"
LC_ALL=C
IFS=$' \\t\\n'

# What is printed can come from an argument, a directory name or 'signet eval'. Control
# characters in it (C0, DEL, and C1 in UTF-8) are replaced, so they cannot clear the screen or
# draw a line that looks like signet's own. Only the first 1000 bytes are shown. The text is
# read a byte at a time: a pattern substitution over a long string takes minutes in bash 3.2.
signet_show() {
  local LC_ALL=C
  local S="$1" OUT="" C="" I=0 CUT=""
  if [ \${#S} -gt 1000 ]; then
    S="\${S:0:1000}"
    CUT="..."
  fi
  while [ $I -lt \${#S} ]; do
    C="\${S:$I:1}"
    case "$C" in
      [$'\\001'-$'\\037'$'\\177']) C="?" ;;
    esac
    OUT="$OUT$C"
    I=$((I + 1))
  done
  OUT="\${OUT//$'\\302'[$'\\200'-$'\\237']/?}"
  printf '%s%s' "$OUT" "$CUT"
}

# Messages go out with printf: 'echo' reads backslash escapes when the caller sets xpg_echo
# or POSIXLY_CORRECT, and would turn text back into control characters.
signet_say() {
  printf '%s\\n' "$1" >&2
}

# SIGNET_WRAPPER_EVAL is set only around the 'signet eval' call below. Finding it set here
# means signet (or something it runs) called a wrapped command while evaluating: evaluating
# again would never end, so the command is blocked.
if [ -n "\${SIGNET_WRAPPER_EVAL:-}" ]; then
  signet_say "signet: '${cmdName}' was called while signet was evaluating '$(signet_show "$SIGNET_WRAPPER_EVAL")', command blocked"
  exit 1
fi

# Look the real command up on PATH, using shell builtins only: an external helper could be
# wrapped itself. This wrapper's own directory is skipped; entries are compared as files
# (-ef), so a trailing slash or a symlinked spelling is still skipped. PATH is split by hand
# because 'read' stops at a newline and would cut an entry short.
# Only entries after this wrapper's own (last) place on PATH are used, so a chain of copies
# moves forward through PATH and ends. A signet wrapper found there (a copy of this file) is
# skipped: running it would evaluate and log the same command again.
case "$0" in
  */*) SELF_DIR="\${0%/*}" ;;
  *) SELF_DIR="." ;;
esac
if [ -z "$SELF_DIR" ]; then
  SELF_DIR="/"
fi
ORIGINAL=""
SELF_AFTER_ORIGINAL=""
REST="$PATH:"
while [ -n "$REST" ]; do
  ENTRY="\${REST%%:*}"
  REST="\${REST#*:}"
  if [ -z "$ENTRY" ]; then
    continue
  fi
  if [ "$ENTRY" -ef "$SELF_DIR" ]; then
    if [ -n "$ORIGINAL" ]; then
      SELF_AFTER_ORIGINAL="$ORIGINAL"
    fi
    ORIGINAL=""
    continue
  fi
  if [ -n "$ORIGINAL" ]; then
    continue
  fi
  CANDIDATE="$ENTRY/${cmdName}"
  if [ ! -f "$CANDIDATE" ] || [ ! -x "$CANDIDATE" ]; then
    continue
  fi
  # The marker is on the second line. Reads are bounded so a large file is not read through.
  MARKER=""
  { IFS= read -r -n 256 _; IFS= read -r -n 64 MARKER; } 2>/dev/null < "$CANDIDATE"
  if [ "\${MARKER#"# signet wrapper for "}" != "$MARKER" ]; then
    continue
  fi
  ORIGINAL="$CANDIDATE"
done

if [ -z "$ORIGINAL" ]; then
  if [ -n "$SELF_AFTER_ORIGINAL" ]; then
    signet_say "signet: original '${cmdName}' not found: the wrapper directory '$(signet_show "$SELF_DIR")' is on PATH again after '$(signet_show "$SELF_AFTER_ORIGINAL")', and only entries after its last place are used"
  else
    signet_say "signet: original '${cmdName}' not found in PATH"
  fi
  exit 127
fi

# 'signet eval' signs the request, records the decision in the audit log, and exits 0 only
# when the command is allowed. It needs SIGNET_AGENT and SIGNET_TOKEN; without them it exits 2.
# Anything but 0 blocks the command, and so does a missing signet: a wrapper that cannot ask
# must not run the command.
if ! command -v signet &>/dev/null; then
  signet_say "signet: signet not found in PATH, command blocked: $(signet_show "${cmdName} $*")"
  exit 1
fi

# The line that is evaluated is the command name and its arguments joined with single spaces.
# A blank argument (empty, or only ASCII whitespace) can change which rules that line matches
# without changing what the command does: left in, it separates the words of a deny pattern;
# left out, it takes away what a trailing '*' needs. So the line is evaluated with every
# choice of blank arguments left in or out, and the command runs only if each is allowed.
# ASCII whitespace is listed rather than named as [:space:], whose meaning changes with the
# locale: every other character, visible or not, is kept as text.
MAX_BLANKS=3
BLANKS=0
for ARG in "$@"; do
  case "$ARG" in
    *[!$' \\t\\n\\r\\v\\f']*) ;;
    *) BLANKS=$((BLANKS + 1)) ;;
  esac
done
if [ $BLANKS -gt $MAX_BLANKS ]; then
  signet_say "signet: command blocked, more than $MAX_BLANKS blank arguments: $(signet_show "${cmdName} $*")"
  exit 1
fi

# KEEP is a bit mask over the blank arguments; 0, evaluated first, leaves them all out.
# The arguments that stay are collected and joined once: adding them to a string one at a
# time takes seconds for tens of thousands of arguments.
KEEP=0
while [ $KEEP -lt $((1 << BLANKS)) ]; do
  if [ $BLANKS -eq 0 ]; then
    KEPT=("$@")
  else
    KEPT=()
    BIT=0
    for ARG in "$@"; do
      case "$ARG" in
        *[!$' \\t\\n\\r\\v\\f']*) KEPT+=("$ARG") ;;
        *)
          if [ $(((KEEP >> BIT) & 1)) -eq 1 ]; then
            KEPT+=("$ARG")
          fi
          BIT=$((BIT + 1))
          ;;
      esac
    done
  fi
  if [ \${#KEPT[@]} -eq 0 ]; then
    FULL_CMD="${cmdName}"
  else
    FULL_CMD="${cmdName} \${KEPT[*]}"
  fi

  EVAL_ERR=$(SIGNET_WRAPPER_EVAL="${cmdName}" signet eval "$FULL_CMD" 2>&1 >/dev/null)
  EVAL_RESULT=$?
  if [ -n "$EVAL_ERR" ]; then
    signet_say "$(signet_show "$EVAL_ERR")"
  fi
  if [ $EVAL_RESULT -ne 0 ]; then
    signet_say "signet: command blocked (exit $EVAL_RESULT): $(signet_show "$FULL_CMD")"
    exit 1
  fi
  KEEP=$((KEEP + 1))
done

# A PATH entry can begin with '-'; with './' in front the path is not read as options of 'exec'.
# Read as options, '-', then any number of 'c' and 'l', then 'a' ('-a', '-la', '-ab') makes 'exec'
# take the rest as a name and go on to the arguments. There it reads options in the same way
# and starts the first word after them, which no evaluated line named as a command. A lone '-'
# and the word right after '--' are such words; any other argument beginning with '-' that is
# not an option makes it fail, and with no word left nothing runs. Any other path that begins
# with '-' makes 'exec' fail.
case "$ORIGINAL" in
  -*) ORIGINAL="./$ORIGINAL" ;;
esac

# Execute original command. The arguments are expanded while the shell still works on bytes;
# the command itself gets the caller's LC_ALL, or none if the caller had none.
if [ -n "$LC_ALL_WAS_SET" ]; then
  LC_ALL="$LC_ALL_SAVED" exec "$ORIGINAL" "$@"
else
  exec "$ORIGINAL" "$@"
fi
`;
}

/**
 * PATHに~/.signet/bin/を先頭に追加するための環境設定を生成
 */
export function generatePathSetup(binDir: string): string {
  return `export PATH="${binDir}:$PATH"`;
}
