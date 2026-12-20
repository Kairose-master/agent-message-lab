"""Optional paper build. Requires pandoc, weasyprint and Noto CJK fonts."""
from pathlib import Path
import subprocess
from weasyprint import HTML

root=Path(__file__).resolve().parents[1]
raw=(root/'research/novelty.ko.md').read_text()
sheets=raw.split('<!-- page -->')
labels=['RESEARCH NOTE','ENFORCEMENT','PRIOR ART','REDUCTION','REPLICATION',
        'COUNTEREXAMPLE','ENUMERATION','CRITERION','ASSESSMENT','REFERENCES','REFERENCES']
assert len(sheets)==len(labels)
panels=[]
for i,(sheet,title) in enumerate(zip(sheets,labels)):
    body=subprocess.run(['pandoc','--from=gfm','--to=html','--wrap=none'],input=sheet,
                        text=True,capture_output=True,check=True).stdout
    cls='refs' if i>=9 else 'front' if i==0 else 'body'
    panels.append(f'<section class="{cls}"><div class="over">{i+1:02d} &nbsp; / &nbsp; {title}</div>{body}</section>')
css="""
@page{size:A4;margin:19mm 19mm 19mm;
 @top-left{content:'AGENT MESSAGE LAB';font:700 8pt DejaVu Sans;color:#253331;letter-spacing:1.3pt}
 @top-right{content:'RESEARCH    /    2026.12.20';font:7.6pt DejaVu Sans;color:#607370}
 @bottom-left{content:'INFORMATION FLOW CONTROL      •      TECHNICAL REVIEW';font:7pt DejaVu Sans;color:#71817d;letter-spacing:.6pt}
 @bottom-right{content:counter(page) '  /  ' counter(pages);font:8pt DejaVu Sans;color:#344843}}
*{box-sizing:border-box}
body{font:11.05pt/1.78 'Noto Serif CJK KR','DejaVu Serif';color:#192b2a;margin:0;letter-spacing:-.18pt}
section+section{break-before:page}
.over{border-top:2px solid #2a3c39;padding-top:3.2mm;font:700 8pt 'DejaVu Sans';color:#b04318;letter-spacing:1.15pt}
h1,h2,th,td,blockquote,.refs{font-family:'Noto Sans CJK KR','DejaVu Sans'}
h1{font-size:20pt;line-height:1.38;margin:2.6mm 0 5mm;letter-spacing:-.8pt}
.front h1{font-size:21pt;margin-bottom:3mm}
h2{font-size:12.3pt;color:#125850;line-height:1.44;margin:5.6mm 0 2.6mm}
p{margin:0 0 3mm;orphans:2;widows:2}
b,strong{font-weight:700}
a{color:#125d56;text-decoration:underline}
table{border-collapse:collapse;font-size:9.75pt;line-height:1.48;width:100%;margin:3mm 0 4mm;border-bottom:.8pt solid #c5d1ce;letter-spacing:-.26pt}
th,td{padding:2.1mm 2.2mm;border-bottom:.5pt solid #d4dfdb;text-align:left;vertical-align:top;word-break:keep-all}
th{color:white;background:#223c38;font-weight:600}
tr:nth-child(even){background:#f2f6f4}
tbody td:first-child{font-weight:600;color:#1f413c}
section:nth-child(2) td:first-child{width:21%}
section:nth-child(3) td:first-child{width:24%}
section:nth-child(3) td:nth-child(2){width:36%}
section:nth-child(5) td:first-child{width:34%}
section:nth-child(7) td:first-child{width:77%}
blockquote,pre{margin:4mm 0;padding:3.1mm 4mm;border-left:2pt solid #d0521c;background:#fff4ee;font-size:9.8pt;line-height:1.65}
blockquote p{margin:0}
code{font:9.5pt 'DejaVu Sans Mono','Noto Sans CJK KR'}
.refs h1{font-size:18pt}.refs p{font-size:10.25pt;line-height:1.55;margin:0 0 2.4mm;padding-left:10mm;text-indent:-10mm;letter-spacing:0}
.refs strong{color:#a53a14;font:700 8.6pt 'DejaVu Sans'}
.refs a{text-decoration:none}
"""
page='<html lang="ko"><head><meta charset="utf-8"><title>에이전트 메시지의 공동 관찰과 발신자 선택</title><style>'+css+'</style></head><body>'+''.join(panels)+'</body></html>'
HTML(string=page).write_pdf(root/'research/agent-message-lab-novelty.pdf')
