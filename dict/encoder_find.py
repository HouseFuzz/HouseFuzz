import idaapi
import idautils
import idc
import ida_hexrays
import ida_allins
import ida_funcs
import ida_ua

class InstructionVisitor(idaapi.IDP_Hooks):
        def __init__(self):
            idaapi.IDP_Hooks.__init__(self)
    
        def visit_insn(self, ea):
            if idaapi.decode_insn(ea):
                if idaapi.cmd.itype == idaapi.NN_cmp:
                    return True
            return False
            
def find_string(str_case):
    # 在load, data, rodata段中寻找str_case中的字符串
    return_addr = []
    for target_str in str_case:
        for segment in [".rodata", ".data", ".LOAD"]:
            if(idaapi.get_segm_by_name(segment)):
                segment_start = idaapi.get_segm_by_name(segment).start_ea
                segment_end = idaapi.get_segm_by_name(segment).end_ea
                addr = segment_start
                constant_addr = []
                while addr < segment_end:
                    # 在这个段中搜索目标字符串
                    addr = idc.find_binary(segment_start, idaapi.SEARCH_DOWN, target_str)
                    if addr != idc.BADADDR:
                        constant_addr.append(hex(addr))
                        # print("add b64addr: ", hex(addr))
                        break
                    else:
                        break
                if(constant_addr != []):
                    return_addr += constant_addr 
                    
    return return_addr
                    
                    
def find_constant(constant_case):
    found_list = []
    func_list = idautils.Functions()
    v = InstructionVisitor()
    for func_addr in func_list:
        f = ida_funcs.get_func(func_addr)
        for ea in idautils.Heads(f.start_ea, f.end_ea):
            insn = idaapi.insn_t()
            line_text = idaapi.generate_disasm_line(ea, 0)
            
            length = idaapi.decode_insn(insn, ea)
            # if "SUB" in line_text:
            #    print(line_text)
            #    print("itype: " + str(insn.itype), "idaapi.NN_cmp: ", str(idaapi.NN_cmp))
            if(insn.itype == 20): # CMP in arm
                if(insn.ops[1].type == ida_ua.o_imm):
                    if(insn.ops[1].value < 127):
                        if(chr(insn.ops[1].value) in constant_case):
                            #print("found constant compare varient: ", hex(insn.ops[1].value))
                            found_list.append(hex(func_addr))
            if(insn.itype == 12): # SUB command in arm, usually found in switch case
                if(insn.ops[2].type == ida_ua.o_imm):
                    if(insn.ops[2].value < 127):
                        if(chr(insn.ops[2].value) in constant_case):
                            #print("found sub varient: ", hex(insn.ops[2].value))
                            found_list.append(hex(func_addr))
            if(insn.itype == 204): # li command in mips
                length = idaapi.decode_insn(insn, ea)
                # 如果碰到li命令，接着查看后面是否有使用了这一条li命令的跳转语句，例如bne等
                for step in range(1, 4):
                    next_ea = ea + step*4
                    insn_next = idaapi.insn_t()
                    length = idaapi.decode_insn(insn_next, next_ea)
                    if(insn_next.itype == 110 or insn_next.itype == 112 or insn_next.itype == 204): # beq , bne
                        if(insn.ops[1].type == ida_ua.o_imm):
                            if(insn.ops[1].value < 127):
                                if(chr(insn.ops[1].value) in constant_case):
                                    #print("found li and jmp varient: ", hex(insn.ops[1].value))
                                    found_list.append(hex(func_addr))
    return found_list
                                    
                                    
def get_functions_referencing(addr_case):
        ref_addr = []
        for addr in addr_case:
            for ref in idautils.XrefsTo(int(addr,16), idaapi.XREF_FAR):
                ref_func = idaapi.get_func(ref.frm)
                if ref_func:
                    print("FOUND REF: ", hex(ref_func.start_ea))
                    ref_addr.append(hex(ref_func.start_ea))
                else:
                    # 可能引用到rodata段，再次想上寻找
                    addr = ref.frm
                    print("DEBUG: ", hex(addr))
                    for ref in idautils.XrefsTo(addr, idaapi.XREF_FAR):
                        ref_func = idaapi.get_func(ref.frm)
                        if ref_func:
                            ref_addr.append(hex(ref_func.start_ea))
                    
        if(ref_addr != []):
            return list(set(ref_addr))
        else:
            return []

def filter(func_case):
    def get_funcsize(func):
        return func.end_ea - func.start_ea
    # 删去长度非常大的函数，同时根据函数的特征做一些过滤
    filtered = []
    for item in func_case:
        func = ida_funcs.get_func(int(item, 16))
        if get_funcsize(func) < 500:
            filtered.append(item)
    return list(set(filtered))            
                                    
def find_b64_funcs():
    string_case = ["\"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789\""]
    constant_case = ['=']
    str_addr = find_string(string_case)
    constant_func = find_constant(constant_case)
    str_funcs = get_functions_referencing(str_addr)
    funcs = str_funcs + constant_func
    
    filtered = filter(funcs)
    return filtered
    # return get_functions_referencing(b64_addr)
    

def find_url_funcs():
    string_case =  [ "\"%00\"", "\"%0A\"", "\"%20\""] 
    constant_case = ['%']
    str_addr = find_string(string_case)
    constant_func = find_constant(constant_case)
    str_funcs = get_functions_referencing(str_addr)
    funcs = str_funcs + constant_func
    
    filtered = filter(funcs)
    return filtered

def find_parse_funcs():
    string_case =  [] 
    constant_case = ['&']
    str_addr = find_string(string_case)
    constant_func = find_constant(constant_case)
    str_funcs = get_functions_referencing(str_addr)
    funcs = str_funcs + constant_func
    
    filtered = filter(funcs)
    return filtered     
 
def get_encoder_funcs(bininfo):
    b64 = find_b64_funcs()
    url = find_url_funcs()
    parse = find_parse_funcs()
    
    ret_b64 = [x for x in b64 if x not in parse]
    ret_url = [x for x in url if x not in parse]
    
    bininfo["sink"] = {}
    bininfo["sink"]["url"] = ret_url
    bininfo["sink"]["base64"] = ret_b64
    
    
# TEST        
# print(find_b64_funcs())
# print(find_url_funcs())
# print(find_parse_funcs()) # can be used as probable sources
