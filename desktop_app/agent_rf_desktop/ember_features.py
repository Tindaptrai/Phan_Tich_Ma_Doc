"""Paired adapters for EMBER2024 JSONL and a bounded EXE snapshot, sharing one vectorizer."""
from __future__ import annotations
from collections import Counter
import re
from math import log2, isfinite
import numpy as np
import pefile

SCHEMA='agentrf_ember2024_exe_v1'
DOMAIN='ember2024_pe_executable'
OPTIONAL = dict(zip(
    'magic major_linker_version minor_linker_version major_image_version minor_image_version major_operating_system_version minor_operating_system_version major_subsystem_version minor_subsystem_version sizeof_code sizeof_headers sizeof_image sizeof_initialized_data sizeof_uninitialized_data sizeof_stack_reserve sizeof_stack_commit sizeof_heap_reserve sizeof_heap_commit address_of_entrypoint base_of_code image_base section_alignment checksum number_of_rvas_and_sizes'.split(),
    'Magic MajorLinkerVersion MinorLinkerVersion MajorImageVersion MinorImageVersion MajorOperatingSystemVersion MinorOperatingSystemVersion MajorSubsystemVersion MinorSubsystemVersion SizeOfCode SizeOfHeaders SizeOfImage SizeOfInitializedData SizeOfUninitializedData SizeOfStackReserve SizeOfStackCommit SizeOfHeapReserve SizeOfHeapCommit AddressOfEntryPoint BaseOfCode ImageBase SectionAlignment CheckSum NumberOfRvaAndSizes'.split(), strict=True))
DIRS='EXPORT IMPORT RESOURCE EXCEPTION SECURITY BASERELOC DEBUG COPYRIGHT GLOBALPTR TLS LOAD_CONFIG BOUND_IMPORT IAT DELAY_IMPORT COM_DESCRIPTOR RESERVED'.split()
DLL_FLAGS={'HIGH_ENTROPY_VA':32,'DYNAMIC_BASE':64,'NX_COMPAT':256,'NO_SEH':1024,'GUARD_CF':16384,'TERMINAL_SERVER_AWARE':32768}
SECTIONS=['.text','.data','.rdata','.rsrc','.reloc','.idata','.tls','.pdata','.bss']
STRINGS=re.compile(rb'[\x20-\x7f]{5,}')
GROUPS={'pe':'Các trường tiêu đề PE','dir':'Kích thước các thư mục dữ liệu PE','sections':'Cấu trúc section và phần dữ liệu nối thêm','imports':'Bảng nhập thư viện và hàm','bytes':'Phân bố byte và entropy','strings':'Thống kê chuỗi ASCII'}

def vector(a):
    """No path, submission time, hashes, family, detection data, labels or tool output."""
    n=a['general']['size']
    coff=a['header']['coff'];opt=a['header']['optional']
    sec=a['section']['sections'];ove=a['section']['overlay']
    dirs={x['name']:x['size'] for x in a['datadirectories'] if 'name' in x}
    hist=a['histogram']
    if n<=0 or len(hist)!=256 or sum(hist)!=n or not sec:raise ValueError('Invalid size, section or histogram')
    f={'pe.size':n, 'pe.sections':coff['number_of_sections'],'pe.symbols':coff['number_of_symbols'],
       'pe.gui':int(opt['subsystem']=='IMAGE_SUBSYSTEM_WINDOWS_GUI')}
    f.update({'pe.'+k:opt[k] for k in OPTIONAL})
    f.update({'pe.'+k:int(k in opt['dll_characteristics']) for k in DLL_FLAGS})
    f.update({'dir.'+k:dirs.get(k,0) for k in DIRS[:15]})
    f['sections.overlay']=ove['size'];f['sections.overlay_ratio']=ove['size']/n
    f['sections.overlay_entropy']=ove['entropy']
    f['sections.rwx']=sum('MEM_WRITE' in s['props'] and 'MEM_EXECUTE' in s['props'] for s in sec)
    f['sections.empty']=sum(s['size']==0 for s in sec)
    for key in ('size','entropy','vsize'):
        vals=[s[key] for s in sec]
        f.update({'sections.'+key+'_'+name:v for name,v in [('min',min(vals)),('max',max(vals)),('mean',sum(vals)/len(vals))]})
    for k in SECTIONS:
        match=[s for s in sec if s['name']==k]
        f['sections.'+k[1:]+'_size']=sum(s['size'] for s in match)
        f['sections.'+k[1:]+'_entropy']=max((s['entropy'] for s in match),default=0)
    imports=a['imports'];f['imports.dll']=len(imports);f['imports.api']=sum(map(len,imports.values()))
    f['imports.max']=max(map(len,imports.values()),default=0)
    for dll in ('kernel32','user32','gdi32','shell32','advapi32','ole32','mscoree','ntdll','wininet','ws2_32'):
        f['imports.'+dll]=sum(len(v) for k,v in imports.items() if k.lower()==dll+'.dll')
    f['strings.count']=a['strings']['numstrings'];f['strings.mean']=a['strings']['avlength']
    f['strings.density']=f['strings.count']/n
    f['bytes.entropy']=-sum(c/n*log2(c/n) for c in hist if c)
    f['bytes.distinct']=sum(c>0 for c in hist)
    f.update({f'bytes.bin_{i:02x}':v/n for i,v in enumerate(hist)})
    if not all(isfinite(v) for v in f.values()):raise ValueError('Nonfinite feature')
    return f

def read_exe(raw):
    """Read data only. Reject DLLs, system images, unsupported subsystems and malformed PE."""
    if len(raw)>20*1024**2 or raw[:2]!=b'MZ':raise ValueError('Expected EXE <= 20 MiB')
    with pefile.PE(data=raw,fast_load=True) as pe:
        h=pe.FILE_HEADER;o=pe.OPTIONAL_HEADER
        if h.Characteristics & (0x2000|0x1000) or not h.Characteristics&2 or o.Subsystem not in (2,3) or o.Magic not in (267,523):
            raise ValueError('RF EMBER2024 chỉ hỗ trợ ảnh EXE PE32/PE32+ có subsystem Windows GUI hoặc CUI.')
        if not pe.sections or len(pe.sections)!=h.NumberOfSections:raise ValueError('Invalid sections')
        pe.parse_data_directories(directories=[1])
        imports={}
        for d in getattr(pe,'DIRECTORY_ENTRY_IMPORT',[]):
            imports[d.dll.decode(errors='replace')]=[None]*sum(bool(e.name) or e.ordinal is not None for e in d.imports)
        opt={k:getattr(o,v) for k,v in OPTIONAL.items()}
        opt['subsystem']=pefile.SUBSYSTEM_TYPE[o.Subsystem]
        opt['dll_characteristics']=[k for k,v in DLL_FLAGS.items() if o.DllCharacteristics&v]
        sections=[dict(name=s.Name.strip(b'\x00').decode(errors='ignore').lower(),size=s.SizeOfRawData,
                       vsize=s.Misc_VirtualSize,entropy=s.get_entropy(),
                       props=[k for k,v in [('MEM_WRITE',0x80000000),('MEM_EXECUTE',0x20000000)] if s.Characteristics&v])
                  for s in pe.sections]
        overlay=pe.get_overlay() or b'';m=len(overlay)
        ent=-sum(v/m*log2(v/m) for v in Counter(overlay).values()) if m else 0
        count=length=0
        for match in STRINGS.finditer(raw):
            count+=1;length+=match.end()-match.start()
        return {'general':{'size':len(raw)},'header':{'coff':{'number_of_sections':h.NumberOfSections,'number_of_symbols':h.NumberOfSymbols},'optional':opt},
                'section':{'sections':sections,'overlay':{'size':m,'entropy':ent}},'imports':imports,
                'strings':{'numstrings':count,'avlength':length/max(count,1)},
                'datadirectories':[{'name':k,'size':d.Size} for k,d in zip(DIRS,o.DATA_DIRECTORY)],
                'histogram':np.bincount(np.frombuffer(raw,dtype=np.uint8),minlength=256).tolist()}

