#!/usr/bin/env python3
"""Traductions de VulnWatch.

  python3 tools/i18n.py extract   → locales/vulnwatch.pot (chaînes __()/_n() du domaine « vulnwatch »)
  python3 tools/i18n.py build     → met à jour les .po (nouvelles chaînes vides) et compile les .mo
  python3 tools/i18n.py check     → code de sortie 1 si une chaîne n'est pas traduite en anglais,
                                     et liste les textes français encore écrits en dur (avertissement)

Les chaînes sources sont en français. GLPI se rabat sur en_GB.mo quand la langue de l'utilisateur
n'a pas de fichier : les variantes françaises (fr_FR, fr_CA, fr_BE) ont donc leur propre .mo, vide,
pour garder le français.
"""
import glob, os, re, shutil, sys
import polib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOC = os.path.join(ROOT, 'locales')
FRENCH = ['fr_FR', 'fr_CA', 'fr_BE']
TRANSLATED = ['en_GB']
SQ = r"'((?:\\.|[^'\\])*)'"
DQ = r'"((?:\\.|[^"\\])*)"'
S = f'(?:{SQ}|{DQ})'

def unescape(s, quote):
    return s.replace("\\'", "'") if quote == "'" else s.encode().decode('unicode_escape').encode('latin-1').decode('utf-8')

def sources():
    files = glob.glob(f'{ROOT}/src/**/*.php', recursive=True) + glob.glob(f'{ROOT}/front/*.php') + [f'{ROOT}/setup.php', f'{ROOT}/hook.php']
    return sorted(f for f in files if os.path.isfile(f))

def extract():
    pot = polib.POFile()
    pot.metadata = {'Project-Id-Version': 'vulnwatch', 'Content-Type': 'text/plain; charset=UTF-8', 'Content-Transfer-Encoding': '8bit',
                    'Plural-Forms': 'nplurals=2; plural=(n > 1);', 'Language': 'fr_FR'}
    seen = {}
    one = re.compile(rf"\b__s?\(\s*{S}\s*,\s*'vulnwatch'\s*\)")
    # raccourcis de front/config.php : $t('…') et $hint('…') appellent __(…, 'vulnwatch')
    short = re.compile(rf"\$(?:t|hint)\(\s*{S}\s*\)")
    plural = re.compile(rf"\b_n\(\s*{S}\s*,\s*{S}\s*,\s*[^,()]+(?:\([^()]*\))?\s*,\s*'vulnwatch'\s*\)")
    for f in sources():
        txt = open(f, encoding='utf-8').read()
        rel = os.path.relpath(f, ROOT)
        for m in list(one.finditer(txt)) + list(short.finditer(txt)):
            msg = unescape(m.group(1), "'") if m.group(1) is not None else unescape(m.group(2), '"')
            line = txt.count('\n', 0, m.start()) + 1
            seen.setdefault((msg, None), []).append((rel, line))
        for m in plural.finditer(txt):
            s1 = unescape(m.group(1), "'") if m.group(1) is not None else unescape(m.group(2), '"')
            s2 = unescape(m.group(3), "'") if m.group(3) is not None else unescape(m.group(4), '"')
            line = txt.count('\n', 0, m.start()) + 1
            seen.setdefault((s1, s2), []).append((rel, line))
    for (msg, pl), occ in sorted(seen.items(), key=lambda x: x[0][0]):
        pot.append(polib.POEntry(msgid=msg, msgid_plural=pl or '', msgstr='' if pl is None else '', msgstr_plural={0: '', 1: ''} if pl else {}, occurrences=occ))
    os.makedirs(LOC, exist_ok=True)
    pot.save(os.path.join(LOC, 'vulnwatch.pot'))
    return pot

def build():
    pot = extract()
    for lang in TRANSLATED + FRENCH[:1]:
        path = os.path.join(LOC, f'{lang}.po')
        po = polib.pofile(path) if os.path.exists(path) else polib.POFile()
        po.metadata = dict(pot.metadata, Language=lang, **({'Plural-Forms': 'nplurals=2; plural=(n != 1);'} if lang.startswith('en') else {}))
        po.merge(pot)
        # Les chaînes disparues du code ne sont pas gardées
        for e in [e for e in po if e.obsolete]:
            po.remove(e)
        if lang in FRENCH:
            for e in po:  # source déjà en français : pas de traduction (repli sur la chaîne source)
                e.msgstr = ''
                if e.msgid_plural:
                    e.msgstr_plural = {0: '', 1: ''}
        po.save(path)
        po.save_as_mofile(os.path.join(LOC, f'{lang}.mo'))
    # Autres variantes françaises : même fichier (sinon GLPI se rabattrait sur l'anglais)
    for lang in FRENCH[1:]:
        shutil.copyfile(os.path.join(LOC, f'{FRENCH[0]}.mo'), os.path.join(LOC, f'{lang}.mo'))
    return pot

ACCENTED = re.compile(r"(['\"])([^'\"]*[éèêàâùûçôîÉÈÀ][^'\"]*)\1")
def check():
    pot = extract()
    ok = True
    for lang in TRANSLATED:
        po = polib.pofile(os.path.join(LOC, f'{lang}.po'))
        done = {e.msgid for e in po if (e.msgstr or (e.msgstr_plural and all(e.msgstr_plural.values()))) and 'fuzzy' not in e.flags}
        missing = [e.msgid for e in pot if e.msgid not in done]
        print(f'{lang} : {len(pot) - len(missing)}/{len(pot)} chaînes traduites')
        for m in missing[:40]:
            print('   manquante :', m[:100])
        ok = ok and not missing
    hard = []
    for f in sources():
        for n, line in enumerate(open(f, encoding='utf-8'), 1):
            code = line.split('//')[0]
            if "'vulnwatch'" in code or code.strip().startswith(('*', '/*', '#')):
                continue
            if ('echo' in code or 'Ui::' in code or 'badge(' in code) and ACCENTED.search(code):
                hard.append(f'{os.path.relpath(f, ROOT)}:{n}')
    print(f'avertissement : {len(hard)} ligne(s) avec du texte français écrit en dur (non traduisible)')
    return ok

if __name__ == '__main__':
    cmd = sys.argv[1] if len(sys.argv) > 1 else 'check'
    if cmd == 'extract':
        print(len(extract()), 'chaînes')
    elif cmd == 'build':
        print(len(build()), 'chaînes')
    else:
        sys.exit(0 if check() else 1)
