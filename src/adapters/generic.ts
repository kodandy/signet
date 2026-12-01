import { existsSync, writeFileSync, mkdirSync, openSync, readSync, closeSync, fstatSync, statSync, unlinkSync, constants } from "node:fs";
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
    writeFileSync(join(binDir, cmdName), generateWrapperScript(cmdName), { mode: 0o755 });
    wrappedCommands.push(cmdName);
  }

  return wrappedCommands;
}

function generateWrapperScript(cmdName: string): string {
  return `#!/usr/bin/env bash
${WRAPPER_MARKER}${cmdName}
# Intercepts command execution for policy checking

# SIGNET_WRAPPER_EVAL is set only around the 'signet eval' call below. Finding it set here
# means signet (or something it runs) called a wrapped command while evaluating: evaluating
# again would never end, so the command is blocked.
if [ -n "\${SIGNET_WRAPPER_EVAL:-}" ]; then
  echo "signet: '${cmdName}' was called while signet was evaluating '$SIGNET_WRAPPER_EVAL', command blocked" >&2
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
    # %q: a directory name can hold control characters, which must not reach the terminal as they are.
    printf "signet: original '${cmdName}' not found: the wrapper directory %q is on PATH again after %q, and only entries after its last place are used\\n" "$SELF_DIR" "$SELF_AFTER_ORIGINAL" >&2
  else
    echo "signet: original '${cmdName}' not found in PATH" >&2
  fi
  exit 127
fi

# Build the full command string for policy check. Arguments that are empty or hold only
# ASCII whitespace are skipped so that they cannot add a space that moves the string past a
# deny pattern. The characters are listed rather than named as [:space:], whose meaning
# changes with the locale: every other character, visible or not, is kept as text.
FULL_CMD="${cmdName}"
for ARG in "$@"; do
  case "$ARG" in
    *[!$' \\t\\n\\r\\v\\f']*) FULL_CMD="$FULL_CMD $ARG" ;;
  esac
done

# Evaluate with signet. 'signet eval' signs the request, records the decision in the
# audit log, and exits 0 only when the command is allowed. It needs SIGNET_AGENT and
# SIGNET_TOKEN; without them it exits 2. Anything but 0 blocks the command, and so does
# a missing signet: a wrapper that cannot ask must not run the command.
if ! command -v signet &>/dev/null; then
  echo "signet: signet not found in PATH, command blocked: $FULL_CMD" >&2
  exit 1
fi

SIGNET_WRAPPER_EVAL="${cmdName}" signet eval "$FULL_CMD" >/dev/null
EVAL_RESULT=$?
if [ $EVAL_RESULT -ne 0 ]; then
  echo "signet: command blocked (exit $EVAL_RESULT): $FULL_CMD" >&2
  exit 1
fi

# Execute original command
exec "$ORIGINAL" "$@"
`;
}

/**
 * PATHに~/.signet/bin/を先頭に追加するための環境設定を生成
 */
export function generatePathSetup(binDir: string): string {
  return `export PATH="${binDir}:$PATH"`;
}
