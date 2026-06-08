# sandbox/detonator.py
import sys, json, hashlib, magic, pefile, yara
from pathlib import Path

YARA_RULES_PATH = Path('/sandbox/rules.yar')

def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def static_triage(filepath: str) -> dict:
    data = Path(filepath).read_bytes()
    result = {
        'sha256': sha256(data),
        'size_bytes': len(data),
        'magic': magic.from_buffer(data),
        'mime': magic.from_buffer(data, mime=True),
        'pe_info': None,
        'yara_matches': [],
    }

    # PE header analysis
    try:
        pe = pefile.PE(data=data)
        result['pe_info'] = {
            'imports': [e.dll.decode(errors='replace')
                        for e in getattr(pe, 'DIRECTORY_ENTRY_IMPORT', [])],
            'sections': [s.Name.decode(errors='replace').strip('\x00')
                         for s in pe.sections],
            'timestamp': pe.FILE_HEADER.TimeDateStamp,
            'entry_point': hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
        }
    except Exception:
        pass  # not a PE file

    # YARA matching
    if YARA_RULES_PATH.exists():
        rules = yara.compile(str(YARA_RULES_PATH))
        matches = rules.match(data=data)
        result['yara_matches'] = [m.rule for m in matches]

    return result

if __name__ == '__main__':
    filepath = sys.argv[1]
    print(json.dumps(static_triage(filepath)))
