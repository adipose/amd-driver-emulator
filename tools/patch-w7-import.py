"""patch-w7-import.py <in d3d9.dll> <out d3d9w7.dll>

Windows 7's d3d9.dll imports USER32!SfmDxGetSwapChainStats, which Windows 10 no longer exports, so the loader
refuses the copy with error 127. This renames that one import to another USER32 export of no greater length
(GetSysColor), so the copy loads; w7host then points the import slot at a stub that fails the call the way
an old DWM would. Only the name string in the import table changes: code and data are the user's bytes.
"""
import sys
import pefile

OLD = b'SfmDxGetSwapChainStats'
NEW = b'GetSysColor'

pe = pefile.PE(sys.argv[1])
data = bytearray(pe.__data__)
done = 0
for e in pe.DIRECTORY_ENTRY_IMPORT:
    for i in e.imports:
        if i.name == OLD:
            # pefile gives the hint/name RVA in i.hint_name_table_rva; the name starts 2 bytes in.
            name_rva = i.hint_name_table_rva + 2
            off = pe.get_offset_from_rva(name_rva)
            assert bytes(data[off:off + len(OLD)]) == OLD, 'name not where expected'
            data[off:off + len(OLD)] = NEW + b'\0' * (len(OLD) - len(NEW))
            done += 1
if done != 1:
    raise SystemExit('expected one import to patch, found %d' % done)
open(sys.argv[2], 'wb').write(data)
print('patched %s -> %s' % (OLD.decode(), NEW.decode()))
