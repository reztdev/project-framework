#!/usr/bin/env python3
# framework_shell.py
"""
RZF minimal framework shell (Metasploit-like)
- command registry via @command
- tab completion for commands + modules directory scanning
- dynamic prompt showing short module path: rzf (win/reverse)> 
- module model: modules should define `Module` class inheriting RzfModuleBase
"""
import cmd
import shlex
import readline
import sys
import os
import time
import platform
import threading
import importlib.util
from types import ModuleType
from typing import Callable, Dict, List, Optional, Tuple, Any

# ensure lib/ is importable as package 'lib'
_here = os.path.dirname(os.path.abspath(__file__))
lib_path = os.path.join(_here, "lib")
if lib_path not in sys.path:
    sys.path.insert(0, lib_path)

# config
SHELL_NAME = "rzf"
_MODULES_ROOT = "modules"
_MODULE_SEARCH_PATHS = [_MODULES_ROOT, "etc", "src"]
_MODULES_CACHE: List[str] = []
_MODULES_CACHE_TS = 0.0
_MODULES_CACHE_TTL = 2.0

# registry types
CommandFn = Callable[['FrameworkShell', str], None]
CompleterFn = Callable[['FrameworkShell', str, int, List[str]], List[str]]

class CommandSpec:
    def __init__(self, name: str, fn: CommandFn, help_text: str = "", aliases: Optional[List[str]] = None,
                 completer: Optional[CompleterFn] = None):
        self.name = name
        self.fn = fn
        self.help_text = help_text or (fn.__doc__ or "")
        self.aliases = aliases or []
        self.completer = completer

_registry: Dict[str, CommandSpec] = {}
_alias_map: Dict[str, str] = {}

def command(name: str, help_text: str = "", aliases: Optional[List[str]] = None,
            completer: Optional[CompleterFn] = None):
    def deco(fn: CommandFn):
        spec = CommandSpec(name=name, fn=fn, help_text=help_text, aliases=aliases, completer=completer)
        _registry[name] = spec
        if aliases:
            for a in aliases:
                _alias_map[a] = name
        return fn
    return deco

# module discovery
def _gather_module_paths(root_dir: str = _MODULES_ROOT) -> List[str]:
    out: List[str] = []
    if not os.path.isdir(root_dir):
        return out
    for dirpath, _, filenames in os.walk(root_dir):
        rel_dir = os.path.relpath(dirpath, root_dir)
        rel_dir = "" if rel_dir == "." else rel_dir.replace(os.sep, "/")
        for fname in filenames:
            name, ext = os.path.splitext(fname)
            if not name or name == "__init__":
                continue
            if ext.lower() != ".py":
                continue
            if rel_dir:
                out.append(f"{rel_dir}/{name}")
            else:
                out.append(name)
    return sorted(out)

def get_cached_modules(force_refresh: bool = False) -> List[str]:
    global _MODULES_CACHE, _MODULES_CACHE_TS
    now = time.time()
    if force_refresh or (now - _MODULES_CACHE_TS) > _MODULES_CACHE_TTL or not _MODULES_CACHE:
        _MODULES_CACHE = _gather_module_paths(_MODULES_ROOT)
        _MODULES_CACHE_TS = now
    return _MODULES_CACHE

def _resolve_module_file(module_path: str) -> str:
    candidate_rel = module_path.replace("/", os.sep) + ".py"
    for root in _MODULE_SEARCH_PATHS:
        candidate = os.path.join(root, candidate_rel)
        if os.path.isfile(candidate):
            return candidate
    raise FileNotFoundError(f"Module file for '{module_path}' not found in {_MODULE_SEARCH_PATHS}")

def load_module_from_path(module_path: str) -> ModuleType:
    file_path = _resolve_module_file(module_path)
    mod_name = f"mf_module_{module_path.replace('/', '_')}"
    spec = importlib.util.spec_from_file_location(mod_name, file_path)
    if spec is None:
        raise ImportError(f"Unable to create spec for {file_path}")
    mod = importlib.util.module_from_spec(spec)
    loader = spec.loader
    assert loader is not None
    loader.exec_module(mod)
    setattr(mod, "__mf_path__", file_path)
    return mod

# completers
def complete_show(shell: 'FrameworkShell', text: str, arg_index: int, tokens: List[str]) -> List[str]:
    candidates = ["options", "modules"]
    if not text:
        return candidates
    return [c for c in candidates if c.startswith(text)]

def _next_level_segments(modules: List[str], prefix: str) -> List[str]:
    """
    Given a list of module paths and a prefix like 'exploit' or 'exploit/windows',
    return useful completions WITHOUT trailing slashes.

    Behavior:
     - If prefix is empty, return top-level segments (e.g. 'exploit', 'auxiliary').
     - If prefix points to a parent segment, return either the next segment
       (e.g. 'windows') or full module paths that extend the prefix.
     - Always return strings without a trailing '/' to avoid odd insertion points.
    """
    prefix = (prefix or "").rstrip("/")
    results = set()

    # If prefix is empty -> return top-level segments
    if not prefix:
        for m in modules:
            first = m.split("/", 1)[0]
            results.add(first)
        return sorted(results)

    # Find modules that start with prefix (exact match or children)
    for m in modules:
        if not m.startswith(prefix):
            continue
        rest = m[len(prefix):].lstrip("/")  # remaining after prefix
        if not rest:
            # module exactly equals prefix
            results.add(m)
            continue
        # take first remaining segment
        first = rest.split("/", 1)[0]
        # If there is more after this segment, suggest the combined prefix + '/' + first + (rest_more)
        # but return without trailing slash. eg: "exploit/windows" or "exploit/windows/smb"
        # Build candidate as either full module (if single) or next segment as prefix + "/" + first
        candidate_prefix = f"{prefix}/{first}"
        # If there are modules deeper under candidate_prefix, we still present candidate_prefix
        results.add(candidate_prefix)
        # Also, if the remaining has no further '/', it means the full module is prefix/first -> include it
        if "/" not in rest:
            results.add(f"{prefix}/{rest}")

    return sorted(results)


def complete_module_names(shell: 'FrameworkShell', text: str, arg_index: int, tokens: List[str]) -> List[str]:
    """
    Safer completer for module paths.

    Behavior:
    - If text empty -> return top-level segments (exploit, auxiliary, ...)
    - If text has partial segment -> return full module paths or next-level prefixes (no trailing '/')
    - Matching is case-sensitive for paths, but when matching tokens we use startswith on the stored list.
    """
    all_modules = get_cached_modules()
    if not all_modules:
        return []

    text = (text or "").strip()

    # If user hasn't started typing a token, return top-level segments
    if not text:
        tops = sorted({m.split("/")[0] for m in all_modules if m})
        return tops

    # If text exactly equals a module => return that exact module
    exact_matches = [m for m in all_modules if m == text]
    if exact_matches:
        return exact_matches

    # If text resembles a prefix (contains '/'), prefer modules that startwith text
    starts = [m for m in all_modules if m.startswith(text)]
    if starts:
        # return full matching module paths and/or useful next-level prefixes
        # collect distinct suggestions (full paths and immediate next prefixes)
        suggestions = set()
        for m in starts:
            # if m equals text or deeper, propose full path
            suggestions.add(m)
            # propose immediate next prefix (without trailing slash)
            rest = m[len(text):].lstrip("/")
            if rest:
                first = rest.split("/", 1)[0]
                suggestions.add(f"{text.rstrip('/')}/{first}")
        return sorted(suggestions)

    # Otherwise try fuzzy/substring matches anywhere in module path
    subs = [m for m in all_modules if text in m]
    if subs:
        # keep results tidy
        return sorted(subs)

    # Fallback: return top-level segments that startwith text
    tops = sorted({m.split("/")[0] for m in all_modules if m.startswith(text)})
    return tops

# def _next_level_segments(modules: List[str], prefix: str) -> List[str]:
#     segs = set()
#     prefix = prefix.rstrip("/")
#     for m in modules:
#         if not m.startswith(prefix):
#             continue
#         remaining = m[len(prefix):].lstrip("/")
#         if not remaining:
#             segs.add(m)
#             continue
#         first = remaining.split("/")[0]
#         if "/" in remaining:
#             segs.add(f"{prefix}/{first}/" if prefix else f"{first}/")
#         else:
#             segs.add(f"{prefix}/{first}" if prefix else first)
#     return sorted(segs)

# def complete_module_names(shell: 'FrameworkShell', text: str, arg_index: int, tokens: List[str]) -> List[str]:
#     all_modules = get_cached_modules()
#     if not all_modules:
#         return []
#     text = (text or "").strip()
#     if not text:
#         tops = sorted({m.split("/")[0] for m in all_modules if m})
#         return tops
#     exact_matches = [m for m in all_modules if m == text]
#     if exact_matches:
#         return exact_matches
#     starts = [m for m in all_modules if m.startswith(text)]
#     if starts:
#         if text.endswith("/"):
#             return _next_level_segments(all_modules, text.rstrip("/"))
#         return _next_level_segments(all_modules, text)
#     subs = [m for m in all_modules if text in m]
#     return subs

# prompt helpers
def _friendly_module_short(module_path: str, max_segments: int = 2) -> str:
    if not module_path:
        return ""
    segs = module_path.split("/")
    short = "/".join(segs[-max_segments:])
    short = short.replace("windows", "win").replace("linux", "lin")
    return short

# shell
class FrameworkShell(cmd.Cmd):
    intro = "Welcome to RZF shell. Type 'help' or 'h'."

    def __init__(self):
        super().__init__()
        self.context = {
            "options": {},
            "workspace": None,
            "sessions": {},
            "module_obj": None,
        }
        self.base_prompt = f"{SHELL_NAME}"
        self.update_prompt()
        readline.set_completer_delims(' \t\n')
        self._build_dynamic_complete_functions()

    def update_prompt(self):
        ws = self.context.get("workspace")
        target = self.context.get("module_target_short")
        if ws:
            short = _friendly_module_short(ws)
            if target:
                self.prompt = f"{self.base_prompt} ({target}/{short})> "
            else:
                self.prompt = f"{self.base_prompt} ({short})> "
        else:
            self.prompt = f"{self.base_prompt}> "

    def _split_cmd(self, line: str) -> Tuple[str, str]:
        line = line.strip()
        if not line:
            return "", ""
        parts = shlex.split(line)
        cmd_name = parts[0]
        rest = line[len(cmd_name):].strip()
        return cmd_name, rest

    def default(self, line: str):
        if not line.strip():
            return
        cmd_name, rest = self._split_cmd(line)
        cmd_name = _alias_map.get(cmd_name, cmd_name)
        spec = _registry.get(cmd_name)
        if spec:
            try:
                spec.fn(self, rest)
            except Exception as e:
                print(f"[!] error running {cmd_name}: {e}")
        else:
            print(f"Unknown command: {cmd_name}. Type 'help' to see available commands.")

    def do_h(self, arg):
        self.do_help(arg)

    def do_help(self, arg):
        if not arg:
            names = sorted(_registry.keys())
            print("Available commands:")
            for n in names:
                spec = _registry[n]
                aliases = f" (aliases: {', '.join(spec.aliases)})" if spec.aliases else ""
                firstline = spec.help_text.splitlines()[0] if spec.help_text else ""
                print(f"  {n:12} - {firstline}{aliases}")
            print("\nBuiltin:")
            print("  help/h  quit/exit  clear")
        else:
            name = arg.strip()
            name = _alias_map.get(name, name)
            spec = _registry.get(name)
            if spec:
                print(f"Help for {name}:")
                print(spec.help_text or "(no help available)")
            else:
                print(f"No help for {arg}")

    def do_exit(self, arg):
        print("Bye.")
        return True
    def do_quit(self, arg):
        return self.do_exit(arg)
    def do_clear(self, arg):
        os.system('cls' if sys.platform.startswith('win') else 'clear')

    # completion
    def completenames(self, text: str, *ignored):
        completions = []
        for name, spec in _registry.items():
            if name.startswith(text):
                completions.append(name)
            for a in spec.aliases:
                if a.startswith(text):
                    completions.append(a)
        for builtin in ['help', 'h', 'exit', 'quit', 'clear', 'set', 'show', 'use', 'run', 'sessions', 'shell', 'reload_modules', 'back', 'info']:
            if builtin.startswith(text) and builtin not in completions:
                completions.append(builtin)
        return sorted(set(completions))

    def complete(self, text, state):
        buffer = readline.get_line_buffer()
        line = buffer.lstrip()
        tokens = shlex.split(line) if line else []
        begidx = readline.get_begidx()
        if begidx == 0:
            suggestions = self.completenames(text)
        else:
            cmd_name = tokens[0] if tokens else ''
            cmd_name = _alias_map.get(cmd_name, cmd_name)
            spec = _registry.get(cmd_name)
            if spec and spec.completer:
                try:
                    cand = spec.completer(self, text, len(tokens)-1, tokens)
                    suggestions = cand or []
                except Exception:
                    suggestions = []
            else:
                suggestions = []
        try:
            return suggestions[state]
        except IndexError:
            return None

    def _build_dynamic_complete_functions(self):
        readline.set_completer(self.complete)
        readline.parse_and_bind('tab: complete')

# Commands
@command("reload_modules", help_text="Reload module list from disk")
def cmd_reload_modules(shell: FrameworkShell, arg: str):
    get_cached_modules(force_refresh=True)
    print("[+] modules reloaded.")

@command("use", help_text="Load a module (use <module>)", completer=complete_module_names)
def cmd_use(shell: FrameworkShell, arg: str):
    arg = arg.strip()
    if not arg:
        print("Usage: use <module>")
        return
    arg = arg.rstrip("/")
    try:
        mod = load_module_from_path(arg)
    except FileNotFoundError:
        print(f"[!] module not found: {arg}")
        return
    except Exception as e:
        print(f"[!] failed to load module {arg}: {e}")
        return

    # module should define class Module inheriting from RzfModuleBase (import optional)
    if not hasattr(mod, "Module"):
        print("[!] module file must export class 'Module'")
        return

    # instantiate module class
    try:
        inst = mod.Module()
        # target detection
        selected_target = None
        # prefer module-level TARGETS (list of dicts). fallback to attribute TARGET or DefaultTarget
        targets = getattr(inst, "TARGETS", None) or getattr(mod, "TARGETS", None)
        if targets and isinstance(targets, list):
            # try match platform.system()
            system = platform.system().lower()
            for t in targets:
                tp = str(t.get("Platform", "")).lower()
                if tp and tp in system:
                    selected_target = t
                    break
            if not selected_target:
                # fallback choose first
                selected_target = targets[0]
        # store selected target (and short)
        shell.context['module_target'] = selected_target
        if selected_target:
            # build short name like 'win' or 'lin'
            p = str(selected_target.get("Platform", "")).lower()
            shortp = "win" if "win" in p else ("lin" if "linux" in p else p.split()[0] if p else "")
            shell.context['module_target_short'] = shortp
        else:
            shell.context['module_target_short'] = None

    except Exception as e:
        print(f"[!] failed to instantiate Module class: {e}")
        return

    shell.context['workspace'] = arg
    shell.context['module_obj'] = inst
    shell.update_prompt()
    print(f"[+] loaded module: {getattr(inst, 'NAME', arg)}")
    info = getattr(inst, "DESCRIPTION", "") or getattr(mod, "__doc__", "")
    if info:
        print(info.strip().splitlines()[0])

@command("back", help_text="Unload current module and return to main prompt")
def cmd_back(shell: FrameworkShell, arg: str):
    if not shell.context.get("workspace"):
        print("(no module loaded)")
        return
    shell.context['workspace'] = None
    shell.context['module_obj'] = None
    shell.update_prompt()
    print("[+] returned to main context")

@command("show", help_text="Show options or modules (show options|modules)", completer=complete_show)
def cmd_show(shell: FrameworkShell, arg: str):
    arg = arg.strip()
    if arg == "options":
        mod = shell.context.get('module_obj')
        if mod:
            mod.show_options()
        else:
            opts = shell.context['options']
            if not opts:
                print("(no global options set)")
                return
            print("Global Options:")
            for k, v in opts.items():
                print(f"  {k:15} {v}")
    elif arg == "modules":
        mods = get_cached_modules()
        if not mods:
            print("(no modules found)\n")
            return
        print("\nAvailable modules:")
        for m in mods:
            print(f"-  {m}")
        print()
    else:
        print("Usage: show options|modules")


def complete_set(shell: 'FrameworkShell', text: str, arg_index: int, tokens: List[str]) -> List[str]:
    """
    Dynamic completer for 'set' command.
    When user types:
      set <TAB>           -> shows available option names (from module or global)
      set PORT <TAB>      -> no suggestions (expecting value)
    """
    # No module loaded: suggest global options
    mod = shell.context.get("module_obj")

    # first argument (index 1) → option name
    if arg_index == 1:
        if mod and hasattr(mod, "OPTIONS"):
            opts = list(mod.OPTIONS.keys())
        else:
            opts = list(shell.context.get("options", {}).keys())
        if not text:
            return sorted(opts)
        return [o for o in opts if o.lower().startswith(text.lower())]
    else:
        # if already filled option name, don't autocomplete for value
        return []

@command("set", help_text="Set an option for current module or global set <name> <value>", completer=complete_set)
def cmd_set(shell: FrameworkShell, arg: str):
    parts = shlex.split(arg)
    if len(parts) < 2:
        print("Usage: set <name> <value>")
        return
    name, value = parts[0], " ".join(parts[1:])
    mod = shell.context.get('module_obj')
    if mod:
        try:
            parsed = mod.set(name, value)
            print(f"[+] {name} = {parsed}")
            return
        except KeyError:
            # not a module option -> fallthrough to global
            pass
        except Exception as e:
            print(f"[!] failed to set module option: {e}")
            return
    shell.context['options'][name] = value
    print(f"[+] global {name} = {value}")

@command("runbg", help_text="Run current module in background thread (non-blocking). Usage: runbg [name]")
def cmd_runbg(shell: 'FrameworkShell', arg: str):
    """
    Start the loaded module's run() in a background thread.
    Optional arg = name for the background job; otherwise generate one.
    """
    mod = shell.context.get('module_obj')
    if not mod:
        print("[!] No module loaded.")
        return

    name = arg.strip() or f"job_{int(time.time())}"
    def target():
        try:
            print(f"[bg:{name}] started")
            mod.run()
            print(f"[bg:{name}] finished")
        except Exception as e:
            print(f"[bg:{name}] error: {e}")

    t = threading.Thread(target=target, name=name, daemon=True)
    t.start()

    # ensure dict exists
    bg = shell.context.setdefault('bg_threads', {})
    bg[name] = t
    print(f"[+] started background job '{name}' (thread id: {t.ident})")


@command("info", help_text="Show info about current module")
def cmd_info(shell: FrameworkShell, arg: str):
    mod = shell.context.get('module_obj')
    if not mod:
        print("(no module loaded)")
        return
    print(f"Module: {shell.context.get('workspace')}")
    print(f"Name: {getattr(mod, 'NAME', '<no-name>')}")
    print(f"Author: {getattr(mod, 'AUTHOR', [])}")
    doc = getattr(mod, "DESCRIPTION", "") or ""
    if doc:
        print("Description:")
        print("\n".join(doc.strip().splitlines()[:20]))
    print("\nCurrent options:")
    mod.show_options()

@command("run", help_text="Run the loaded module (calls Module.run())")
def cmd_run(shell: FrameworkShell, arg: str):
    mod = shell.context.get('module_obj')
    if not mod:
        print("No module selected. Use 'use <module>' first.")
        return
    print(f"[+] running module {getattr(mod, 'NAME', '<module>')}")
    try:
        mod.run()
    except Exception as e:
        print(f"[!] module runtime error: {e}")

@command("sessions", help_text="List sessions (placeholder)")
def cmd_sessions(shell: FrameworkShell, arg: str):
    sessions = shell.context.get('sessions', {})
    if not sessions:
        print("(no active sessions)")
        return
    for sid, info in sessions.items():
        print(f"{sid}: {info}")

@command("shell", help_text="Open a subshell")
def cmd_shell(shell: FrameworkShell, arg: str):
    import subprocess
    try:
        if sys.platform.startswith('win'):
            subprocess.call(['cmd.exe'])
        else:
            subprocess.call(['/bin/sh'])
    except Exception as e:
        print(f"Failed to start subshell: {e}")

@command("version", help_text="Show framework version")
def cmd_version(shell: FrameworkShell, arg: str):
    print("rzf framework v0.1")

_alias_map['h'] = 'help'

def main():
    shell = FrameworkShell()
    try:
        shell.cmdloop()
    except KeyboardInterrupt:
        print("\nInterrupted. Exiting...")

if __name__ == "__main__":
    main()
