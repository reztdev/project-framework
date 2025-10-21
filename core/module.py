# core/module.py
from typing import Any, Dict

class RzfModuleBase:
    NAME = "Unnamed"
    DESCRIPTION = ""
    AUTHOR = []
    OPTIONS: Dict[str, Dict[str, Any]] = {}

    def __init__(self):
        # datastore holds current values (initialized from OPTIONS defaults)
        self.datastore = {k: v.get("default") for k, v in self.OPTIONS.items()}

    # getters / setters with simple type validation
    def get(self, name: str):
        return self.datastore.get(name)

    def set(self, name: str, value):
        if name not in self.OPTIONS:
            raise KeyError(f"Unknown option '{name}'")
        meta = self.OPTIONS[name]
        expected = meta.get("type", str)
        # boolean special handling
        if expected == bool:
            lv = str(value).lower()
            if lv in ("1", "true", "yes", "y", "on"):
                parsed = True
            elif lv in ("0", "false", "no", "n", "off"):
                parsed = False
            else:
                raise ValueError("invalid boolean value")
        else:
            parsed = expected(value)
        self.datastore[name] = parsed
        return parsed

    def show_options(self):
        print()
        print(f"{'Name':12} {'Current':15} {'Default':10} {'Req':4}  Description")
        for name, meta in self.OPTIONS.items():
            cur = self.datastore.get(name, meta.get("default"))
            default = meta.get("default")
            req = "yes" if meta.get("required") else "no"
            desc = meta.get("desc", "")
            print(f"{name:12} {str(cur):15} {str(default):10} {req:4}  {desc}")
        print()

    # Convenience: return a dict copy of current options
    def options_dict(self):
        return dict(self.datastore)

    # Entrypoint every module should implement (override)
    def run(self):
        raise NotImplementedError("Module must implement run()")
