import json, subprocess, difflib, sys
import os
BASE='v1.18.3'; TIP=os.environ.get('ERRATA_TIP','docs/v1.18.x-errata')
def git(*a): return subprocess.run(['git',*a],capture_output=True,text=True,check=True).stdout
base_commit=git('rev-parse',BASE+'^{commit}').strip()
tip=git('rev-parse',TIP).strip()
files=git('diff','--name-only',base_commit,tip).split()
out={'schema':1,'channel':'stable','release':{'tag':BASE,'commit':base_commit,'repository':'https://github.com/dativo-io/talon','releasedOn':'2026-12-14'},'errata':[]}
for f in files:
    a=git('show',f'{base_commit}:{f}'); b=git('show',f'{tip}:{f}')
    la=a.split('\n'); lb=b.split('\n')
    hunks=[]
    for tag,i1,i2,j1,j2 in difflib.SequenceMatcher(None,la,lb,autojunk=False).get_opcodes():
        if tag=='equal': continue
        hunks.append({'startLine':i1+1,'remove':la[i1:i2],'insert':lb[j1:j2]})
    last=git('log','-1','--format=%H',f'{base_commit}..{tip}','--',f).strip()
    out['errata'].append({'path':f,'originalBlob':git('rev-parse',f'{base_commit}:{f}').strip(),'correctedBlob':git('rev-parse',f'{tip}:{f}').strip(),
        'sourceCommit':tip,'lastChangedIn':last,'review':'https://github.com/dativo-io/talon/pull/711','hunks':hunks})
json.dump(out,open(sys.argv[1],'w'),indent=1,ensure_ascii=False)
print(len(out['errata']),'files', sum(len(e['hunks']) for e in out['errata']),'hunks')
