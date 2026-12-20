"""Optional paper build. Requires pandoc, weasyprint and Noto CJK fonts."""
from pathlib import Path
import subprocess
from weasyprint import HTML

import re
# WeasyPrint ignores word-break: keep-all, so Korean words are kept intact by
# placing U+2060 WORD JOINER between adjacent Hangul syllables in text nodes.
# Preformatted blocks (<pre>) keep their original spacing.
_JOIN = re.compile("(?<=[\uac00-\ud7a3])(?=[\uac00-\ud7a3])")
def keep_korean_words(doc_html):
    parts = re.split(r"(<[^>]+>)", doc_html)
    in_pre = 0
    for i, part in enumerate(parts):
        if part.startswith("<"):
            if re.match(r"<pre\b", part): in_pre += 1
            elif re.match(r"</pre\b", part): in_pre -= 1
            continue
        if in_pre or not part:
            continue
        parts[i] = _JOIN.sub("\u2060", part)
    return "".join(parts)

root=Path(__file__).resolve().parents[1]

import re as _re
from html import unescape as _unescape
def mark_numeric_tables(fragment):
    """Right-align columns whose body cells are all numbers (counts, ratios)."""
    def fix(m):
        table = m.group(0)
        rows = _re.findall(r"<tr[^>]*>(.*?)</tr>", table, _re.S)
        body_rows = [r for r in rows if "<td" in r]
        if not body_rows:
            return table
        cols = []
        for r in body_rows:
            cells = [_re.sub(r"<[^>]+>", "", c).strip() for c in _re.findall(r"<td[^>]*>(.*?)</td>", r, _re.S)]
            cols.append(cells)
        ncol = max(len(c) for c in cols)
        numeric = []
        for j in range(1, ncol):
            vals = [_unescape(c[j]) for c in cols if len(c) > j]
            numeric.append(bool(vals) and all(_re.fullmatch(r"[\d,.]+(/[\d,.]+)?%?", v) for v in vals))
        if ncol >= 3 and all(numeric):
            return table.replace("<table>", '<table class="num">', 1)
        return table
    return _re.sub(r"<table>.*?</table>", fix, fragment, flags=_re.S)
raw=(root/'research/novelty.ko.md').read_text()
sheets=raw.split('<!-- page -->')
labels=['RESEARCH NOTE','ENFORCEMENT','PRIOR ART','REDUCTION','REPLICATION',
        'COUNTEREXAMPLE','ENUMERATION','CRITERION','ASSESSMENT','REFERENCES','REFERENCES']
assert len(sheets)==len(labels)
panels=[]
for i,(sheet,title) in enumerate(zip(sheets,labels)):
    body=subprocess.run(['pandoc','--from=gfm','--to=html','--wrap=none'],input=sheet,
                        text=True,capture_output=True,check=True).stdout
    body=mark_numeric_tables(body)
    cls='refs' if i>=9 else 'front' if i==0 else 'body'
    panels.append(f'<section class="{cls}"><div class="over">{i+1:02d} &nbsp; / &nbsp; {title}</div>{body}</section>')
css=(root/"research/print.css").read_text()
page='<html lang="ko"><head><meta charset="utf-8"><title>에이전트 메시지의 공동 관찰과 발신자 선택</title><style>'+css+'</style></head><body>'+''.join(panels)+'</body></html>'
HTML(string=keep_korean_words(page), base_url=str(root)).write_pdf(root/'research/agent-message-lab-novelty.pdf')
