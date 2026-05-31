import idc
import idaapi
import ida_hexrays
import idautils
import re

def get_gp():
    global_offset_addr = idaapi.get_name_ea(idaapi.BADADDR, "_GLOBAL_OFFSET_TABLE_")
    
    def extract_hex(text):
        pattern = r'0x[0-9a-fA-F]+'
      
        result = re.findall(pattern, text)
        if(len(result) == 0):
            return None
        return result[0]
    
    for func_ea in idautils.Functions():
        func = idaapi.get_func(func_ea)
        ea = func.start_ea
        while True:
            insn = idautils.DecodeInstruction(ea)
            if insn is None:
                break
            if insn.get_canon_mnem() == "li" and idc.print_operand(insn.ea, 0) == "$gp":
                offset = extract_hex(idc.print_operand(insn.ea, 1).split('+')[1])
                if(offset == None):
                    continue
                offset = int(offset, 16)
        
                gp_value = offset + global_offset_addr
        
                print("Calculated value of $gp: %s" % hex(gp_value))
                return gp_value
            ea = idc.next_head(ea, func.end_ea)
    return None


def get_base():
    return idaapi.get_imagebase()


def get_arch():
    processor_type = idaapi.get_inf_structure().procName
    return processor_type

def get_num():
    bits = "64" if idaapi.get_inf_structure().is_64bit() else "32"
    return bits

def get_endness():
    endianness = "big" if idaapi.get_inf_structure().is_be() else "little"
    return endianness

def get_binfo(binfo):
    binfo["basic"] = {}
    binfo["basic"]["base"] = get_base()
    binfo["basic"]["arch"] = get_arch()
    binfo["basic"]["arch_num"] = get_num()
    binfo["basic"]["endiness"] = get_endness()
    if 'mips' in binfo["basic"]["arch"]:
        gp = get_gp()
        if(gp != None):
            binfo["basic"]["gp"] = get_gp()
    else:
        binfo["basic"]["gp"] = -1
    return binfo
    
    
