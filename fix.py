import pathlib, re

p = pathlib.Path(r"C:\Users\ANSHU\Downloads\me\evadus_floating.py")
s = p.read_text(encoding="utf-8", errors="replace")
orig = s

# 1. LONG_PTR: rewrite bad refs, then define it once after the ctypes import
s = re.sub(r"(?:\bctypes\.)?wintypes\.LONG_PTR\b", "LONG_PTR", s)
if "LONG_PTR = " not in s:
    s = re.sub(r"(?m)^(import ctypes[^\n]*)$",
               r"\1\n\nLONG_PTR = ctypes.c_ssize_t", s, count=1)

# 2. members that don't exist on wintypes
s = re.sub(r"(?:\bctypes\.)?wintypes\.HRESULT\b", "ctypes.c_long", s)
s = re.sub(r"(?:\bctypes\.)?wintypes\.FARPROC\b", "ctypes.c_void_p", s)

# 3. cloak off
s = re.sub(r"USE_DWM_CLOAK\s*=\s*True", "USE_DWM_CLOAK = False", s)

# 4. single braces -> doubled, only on stylesheet-ish lines
out = []
for ln in s.split("\n"):
    if any(k in ln for k in ("background-color", "border-radius", "QPushButton",
                             "QLabel", "QWidget")) and "{" in ln:
        ln = re.sub(r"(?<!\{)\{(?!\{)", "{{", ln)
        ln = re.sub(r"(?<!\})\}(?!\})", "}}", ln)
    out.append(ln)
s = "\n".join(out)

if s != orig:
    p.write_text(s, encoding="utf-8")
    print("patched")
else:
    print("NO CHANGES MADE - check the path")
