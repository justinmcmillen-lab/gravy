#!/usr/bin/env python3
# Zero Bot: make, change and delete personas by voice.
# Patches ~/cardface/gemface.py on the CardputerZero. Safe to run twice.
# Run on the Cardputer:
#   curl -fsSL https://raw.githubusercontent.com/justinmcmillen-lab/gravy/main/zerobot/add-persona-maker.py | python3 -
# Undo:
#   cp ~/cardface/gemface.py.before-persona-maker ~/cardface/gemface.py
import os, sys, py_compile

G = os.path.expanduser(sys.argv[1] if len(sys.argv) > 1 else "~/cardface/gemface.py")
src = open(G).read()
if "def save_persona" in src:
    print("Already added.")
    raise SystemExit
orig, ok = src, True


def swap(old, new):
    global src, ok
    if old in src:
        src = src.replace(old, new, 1)
        print("ok  ", old.strip().splitlines()[0][:55])
    else:
        ok = False
        print("MISS", old.strip().splitlines()[0][:55])


swap("def make_config():\n", '''PERSONA_GUIDE = ("The full persona, written like: You are NAME, ... Include who they are and a short backstory, "
    "how they talk (accent, catchphrases, favorite words), how they see the user, a running joke or two, "
    "rules they follow, and one example line. Always end with: Always give a correct, useful answer. Keep replies short. Reply in the user language.")

def clean_name(name):
    return "".join(c for c in (name or "").lower() if c.isalnum())[:24]

def _stash(n):
    old = os.path.join(PDIR, ".old")
    os.makedirs(old, exist_ok=True)
    with open(os.path.join(PDIR, n + ".txt")) as f, open(os.path.join(old, n + "-" + time.strftime("%Y%m%d-%H%M%S") + ".txt"), "w") as g:
        g.write(f.read())

def save_persona(name, text, replace=False):
    n, text = clean_name(name), (text or "").strip()
    if not n or n == "default" or len(text) < 40:
        return "not saved: need a one-word name (not default) and a full description"
    os.makedirs(PDIR, exist_ok=True)
    path = os.path.join(PDIR, n + ".txt")
    if os.path.exists(path):
        if not replace:
            return "not saved: a persona named " + n + " already exists. Ask the user to pick another name or to replace it."
        _stash(n)
    with open(path + ".tmp", "w") as f:
        f.write(text + "\\n")
    os.replace(path + ".tmp", path)
    return "saved as " + n

def read_persona(name):
    path = os.path.join(PDIR, clean_name(name) + ".txt")
    if not os.path.exists(path):
        return "no persona named " + clean_name(name) + ". Saved personas: " + ", ".join(persona_names())
    return open(path).read()

def delete_persona(name):
    n = clean_name(name)
    path = os.path.join(PDIR, n + ".txt")
    if not n or not os.path.exists(path):
        return "no persona named " + n
    _stash(n)
    os.remove(path)
    return "deleted " + n

def make_config():
''')

swap('''"name": {"type": "STRING", "enum": names}}''',
     '''"name": {"type": "STRING", "description": "A saved persona name, or default"}}''')

swap('''    instr += " If the user asks to go home or close this app, say bye briefly and use the go_home tool."
''', '''    instr += " If the user asks to go home or close this app, say bye briefly and use the go_home tool."
    S = lambda d: {"type": "STRING", "description": d}
    tool.function_declarations.extend([
        types.FunctionDeclaration(name="save_persona",
            description="Save a new personality, or replace an existing one after changing it. Write the full persona yourself from the user's idea.",
            parameters={"type": "OBJECT", "properties": {
                "name": S("Short one-word lowercase name, like karl or captainbiscuit"),
                "persona_text": S(PERSONA_GUIDE),
                "replace": {"type": "BOOLEAN", "description": "True only when changing an existing persona"}},
                "required": ["name", "persona_text"]}),
        types.FunctionDeclaration(name="read_persona", description="Read a saved persona's full text before changing it.",
            parameters={"type": "OBJECT", "properties": {"name": S("The persona's name")}, "required": ["name"]}),
        types.FunctionDeclaration(name="delete_persona", description="Delete a saved persona, only after the user says yes to Are you sure.",
            parameters={"type": "OBJECT", "properties": {"name": S("The persona's name")}, "required": ["name"]})])
    instr += (" You can also make, change and delete personas by voice. To make one, write a full, vivid persona from the user's idea and use save_persona. "
              "To change one, use read_persona, rewrite it with the change, and save it with replace set to true. "
              "Before delete_persona, ask 'Are you sure?' and only delete if the user says yes. "
              "After saving, say the name it was saved as and ask if they want to switch to it now. If yes, use switch_persona with that name.")
''')

swap('''                    else:
                        ok = fc.name == "switch_persona" and set_persona(args.get("name", ""))''',
     '''                    elif fc.name == "save_persona":
                        result = save_persona(args.get("name", ""), args.get("persona_text", ""), bool(args.get("replace")))
                    elif fc.name == "read_persona":
                        result = read_persona(args.get("name", ""))
                    elif fc.name == "delete_persona":
                        result = delete_persona(args.get("name", ""))
                    else:
                        raw = args.get("name", "")
                        ok = fc.name == "switch_persona" and (set_persona(raw) or set_persona(clean_name(raw)))''')

if ok:
    open(G + ".before-persona-maker", "w").write(orig)
    open(G, "w").write(src)
    try:
        py_compile.compile(G, doraise=True)
        print("Done! Close and reopen Zero Bot to use it.")
    except py_compile.PyCompileError as e:
        open(G, "w").write(orig)
        print("Error, put the old version back:", e)
else:
    print("Something didn't match, so nothing was changed. Send the MISS lines to Claude.")
