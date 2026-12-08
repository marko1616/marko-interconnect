import pathlib as p,zipfile,hashlib as h,struct as st,json,math,collections,subprocess as s
import argparse
args=argparse.ArgumentParser(description='Static only: inspect pinned ZIP, source script and vendor archives without executing PE files')
args.add_argument('--zip',required=True);args.add_argument('--sha256',required=True);args.add_argument('--source',required=True);args.add_argument('--output',required=True)
options=args.parse_args();root=p.Path.cwd();src=p.Path(options.zip)
assert h.sha256(src.read_bytes()).hexdigest()==options.sha256
out={'package_sha256':h.sha256(src.read_bytes()).hexdigest(),'members':[],'source_commit':options.source}
with zipfile.ZipFile(src) as z:
 for line in z.read('SHA256SUMS').decode().splitlines():
  digest,n=line.split('  ',1);assert h.sha256(z.read(n)).hexdigest()==digest
 for n in z.namelist():
  b=z.read(n);info={'file':n,'bytes':len(b),'sha256':h.sha256(b).hexdigest()}
  if n=='Marko.exe':
   native='bin/Marko.Native.exe' in z.namelist()
   script=s.check_output(['git','show',options.source+':client/src/v1/desktop/gui.ps1']);off=b.find(script)
   if native:
    assert off<0, 'obsolete runtime GUI script remains embedded'
    info['desktop_entry']='compiled bin/Marko.Native.exe --ui; no embedded gui.ps1'
   else:
    assert off>=0
    info['embedded_gui_script']={'file_offset':off,'bytes':len(script),'sha256':h.sha256(script).hexdigest(),'exact_source_match':True}
  if n.endswith(('.exe','.dll')):
   pe=st.unpack_from('<I',b,0x3c)[0];opt=pe+24;sz=st.unpack_from('<H',b,pe+20)[0];count=st.unpack_from('<H',b,pe+6)[0];table=opt+sz
   info.update(machine=hex(st.unpack_from('<H',b,pe+4)[0]),subsystem=st.unpack_from('<H',b,opt+68)[0],entry_rva=st.unpack_from('<I',b,opt+16)[0],image_base=st.unpack_from('<Q',b,opt+24)[0],security_directory=st.unpack_from('<II',b,opt+112+32),sections=[])
   sections=[]
   for i in range(count):
    a=table+40*i;nm=b[a:a+8].split(b'\0')[0].decode(errors='replace');vs,va,rs,ro=st.unpack_from('<IIII',b,a+8);flags=st.unpack_from('<I',b,a+36)[0];raw=b[ro:ro+rs];freq=collections.Counter(raw);ent=-sum((v/len(raw))*math.log2(v/len(raw)) for v in freq.values()) if raw else 0
    info['sections'].append({'name':nm,'vsize':vs,'raw_size':rs,'flags':hex(flags),'entropy':round(ent,3)});sections.append((va,max(vs,rs),ro))
   def offset(rva):
    for va,sz,ro in sections:
     if va<=rva<va+sz:return ro+rva-va
    raise ValueError('unmapped RVA')
   def string(pos):return b[pos:b.index(b'\0',pos)].decode(errors='replace')
   imports=[];rva,size=st.unpack_from('<II',b,opt+120)
   if rva:
    pos=offset(rva)
    while any(b[pos:pos+20]):
     oft,_,_,nm,ft=st.unpack_from('<IIIII',b,pos);dll=string(offset(nm));thunk=offset(oft or ft);symbols=[]
     while (v:=st.unpack_from('<Q',b,thunk)[0]):
      symbols.append('#'+str(v&65535) if v>>63 else string(offset(v)+2));thunk+=8
     imports.append({'dll':dll,'symbols':symbols});pos+=20
   info['imports']=imports
  out['members'].append(info)
# Compare vendored binaries against hash-pinned downloaded archives.
from management.windows_release import ASSETS
out['vendor_archives']=[]
for url,sha,members in ASSETS:
 a=root/'client/target/runtime-downloads'/url.rsplit('/',1)[1];assert h.sha256(a.read_bytes()).hexdigest()==sha
 with zipfile.ZipFile(a) as z,zipfile.ZipFile(src) as package:
  for name,target in members.items():assert z.read(name)==package.read(target if target.startswith('licenses/') else 'bin/'+target)
 out['vendor_archives'].append({'url':url,'sha256':sha,'packaged_bytes_match':True})
p.Path(options.output).write_text(json.dumps(out,indent=2)+'\n');print('Verified package, desktop entry, pinned upstream payload bytes; static PE inventory saved. No PE executed.')
