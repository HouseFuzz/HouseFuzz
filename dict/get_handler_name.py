import idaapi
import idautils
import idc
import ida_bytes
from collections import Counter
from transform_to_taint import has_call_to
import ida_hexrays
import ida_funcs
import re


if(idaapi.get_segm_by_name(".text")):
    text_seg_start = idaapi.get_segm_by_name(".text").start_ea
    text_seg_end = idaapi.get_segm_by_name(".text").end_ea
elif(idaapi.get_segm_by_name("LOAD")):
    text_seg_start = idaapi.get_segm_by_name("LOAD").start_ea
    text_seg_end = idaapi.get_segm_by_name("LOAD").end_ea  
 
if(idaapi.get_segm_by_name(".data")):
    data_seg_start = idaapi.get_segm_by_name(".data").start_ea
    data_seg_end = idaapi.get_segm_by_name(".data").end_ea
elif(idaapi.get_segm_by_name("LOAD")):
    data_seg_start = idaapi.get_segm_by_name("LOAD").start_ea
    data_seg_end = idaapi.get_segm_by_name("LOAD").end_ea
    while(data_seg_end - data_seg_start < 0x1000):
        data_seg_start = idaapi.get_next_seg(data_seg_end).start_ea
        data_seg_end = idaapi.get_next_seg(data_seg_end).end_ea
     

# main()
info = idaapi.get_inf_structure()
if info.is_be():
    print("big endian")
    endian="big"
else:
    print("little endian")
    endian="little"



def check_hasstr(addr, all_addrs):
    str_table = []
    found = 0
    for offset in range(0, 0x80, 4):
        check_addr = addr + offset
        ida_bytes.create_strlit(check_addr, 0, idc.STRTYPE_C)
        store_content = ida_bytes.get_dword(check_addr)
        if idc.get_str_type(store_content) is not None: 
            print("not none") 
            str_content = idc.get_strlit_contents(store_content).decode()
            if " " not in str_content and len(str_content) > 4:
                str_table.append(str_content)
                found = 1
        if found == 0 and idc.get_str_type(check_addr) is not None:
            str_content = idc.get_strlit_contents(check_addr).decode()
            if " " not in str_content and len(str_content) > 4:
                str_table.append(str_content)
                found = 1
    if(found != 0):
        return True, str_table
    return False,None
   

def check_hasstr_v2(addr, all_addrs):
    print("check name for addr " + hex(addr))
    str_table = []
    down_found = 0
    up_found = 0
    down_offset = 4
    up_offset = 4
    found_str = False
    
    while(not down_found):
        check_addr = addr+down_offset
        store_content = ida_bytes.get_dword(check_addr)
        if(hex(store_content) in all_addrs):
            down_found = 1
            break
        down_offset += 4
        if(down_offset > 0x80):
            down_found=1
            break
    down_step = 0
    if(down_found == 1):
        while(down_step != down_offset):
            now_addr = addr + down_step
            print("now check: " + hex(now_addr))
            ida_bytes.create_strlit(now_addr, 0, idc.STRTYPE_C)
            store_content = ida_bytes.get_dword(now_addr)
            if idc.get_str_type(store_content) is not None:
                str_content = idc.get_strlit_contents(store_content).decode()
                if " " not in str_content and len(str_content) > 4:
                    str_table.append(str_content)
            elif idc.get_str_type(now_addr) is not None:
                str_content = idc.get_strlit_contents(now_addr).decode()
                if " " not in str_content and len(str_content) > 4:
                    str_table.append(str_content)
            down_step += 4
    
    
    
    while(not up_found):
        check_addr = addr-up_offset
        store_content = ida_bytes.get_dword(check_addr)
        if(hex(store_content) in all_addrs):
            up_found = 1
            break
        up_offset += 4
        if(up_offset > 0x80):
            up_found=1
            break
    start_addr = addr - up_offset
    up_step = 0
    if(up_found == 1):
        while(up_step != up_offset):
            check_addr = start_addr + up_step
            print("now check: " + hex(check_addr))
            ida_bytes.create_strlit(check_addr, 0, idc.STRTYPE_C)
            store_content = ida_bytes.get_dword(check_addr)
            if idc.get_str_type(store_content) is not None:
                str_content = idc.get_strlit_contents(store_content).decode()
                if " " not in str_content and len(str_content) > 4:
                    str_table.append(str_content)
            elif idc.get_str_type(check_addr) is not None:
                str_content = idc.get_strlit_contents(check_addr).decode()
                if " " not in str_content and len(str_content) > 4:
                    str_table.append(str_content)
            up_step += 4
    
    if(len(str_table) == 0):
        found_str = False
    else:
        found_str = True
        
    print("str_table for " + hex(addr))
    print(str_table)
    return found_str, str_table
    

        
   
def convert_to_hex(num, endianness='big'):
    hex_num = hex(num)[2:]  # 移除0x
    if len(hex_num) % 2 != 0:  # 对奇数长度的十六进制数进行处理，使其长度为偶数，以满足两两分割的需求
        hex_num = '0' + hex_num
    hex_pairs = [hex_num[i:i+2] for i in range(0, len(hex_num), 2)]
    if endianness == 'little':
        hex_pairs = hex_pairs[::-1]  # 小端序，反转数组
    return ' '.join(hex_pairs)
    
def get_name(handlers, func_align):
    def filter_wrong_str(names):
        wrong_list = ['!', '@', '#', '$', '<', '>', '^', '&', '(', ')', ' ', '\\', '\'', '\"', ';', ':', '\\x', '\\t', ' ', '{', '}']
        good_names = []
        for name in names:
            for char in wrong_list:
                if char in name:
                    print(f"Found bad char '{char}' in {name}")
                    continue
            good_names.append(name)
        return good_names
    
    
    # 首先获取全部handler函数地址
    func_ptr_align=func_align
    print("func_align: " + str(func_ptr_align))
    all_handler_addr = []
    for entry in handlers:
        all_handler_addr.extend(entry["func_addr"])
        
    all_handler_addr = list(set(all_handler_addr))
    print("all_handler_addr")
    print(all_handler_addr)
    print("handlers before check_hasstr")
    print(handlers)
    
    for entry in handlers:
        entry["possible_name"] = []
        for addr in entry["func_addr"]:
            xref_cnt = 0
            for func in idautils.XrefsTo(int(addr,16)):
                xref_cnt += 1
            if(xref_cnt > 10):
                continue
            for xref in idautils.XrefsTo(int(addr,16)):
                succ, names = check_hasstr_v2(xref.frm, all_handler_addr)
                if(succ):
                    entry["possible_name"].extend(filter_wrong_str(names))
        
        # 在binary data中寻找
        for addr in entry["func_addr"]:
            print("..search " + addr + " in binary data")
            str_addr = convert_to_hex(int(addr, 16), endian)
            print("binary str_addr " + str_addr)
            data_addr = idc.find_binary(data_seg_start, idaapi.SEARCH_DOWN, str_addr)
            if(data_addr !=0xffffffff):
                data_addr = data_addr - data_addr % 4
                succ, names = check_hasstr_v2(data_addr, all_handler_addr)
                if(succ):
                    entry["possible_name"].extend(filter_wrong_str(names))
            if(func_ptr_align != 0):

                str_addr = convert_to_hex(int(addr, 16)+func_ptr_align, endian) # 转换成data段的函数指针地址
                data_addr = idc.find_binary(data_seg_start, idaapi.SEARCH_DOWN, str_addr)
                if(data_addr !=0xffffffff):
                    data_addr = data_addr - data_addr % 4
                    all_handler_dup = []
                    for item in all_handler_addr:
                        item = hex(int(item,16) + func_ptr_align)
                        all_handler_dup.append(item)
                    succ, names = check_hasstr_v2(data_addr, all_handler_dup)
                    if(succ):
                        entry["possible_name"].extend(filter_wrong_str(names))
                

                str_addr = convert_to_hex(int(addr, 16)-func_ptr_align, endian) # 转换成data段的函数指针地址
                data_addr = idc.find_binary(data_seg_start, idaapi.SEARCH_DOWN, str_addr)
                if(data_addr !=0xffffffff):
                    data_addr = data_addr - data_addr % 4
                    all_handler_dup = []
                    for item in all_handler_addr:
                        item = hex(int(item,16) - func_ptr_align)
                        all_handler_dup.append(item)
                    succ, names = check_hasstr_v2(data_addr, all_handler_dup)
                    if(succ):
                        entry["possible_name"].extend(filter_wrong_str(names))
        
        if(len(entry["possible_name"]) == 0):
            # 在binary text中寻找
            for addr in entry["func_addr"]:
                str_addr = convert_to_hex(int(addr, 16), endian)
                data_addr = idc.find_binary(text_seg_start, idaapi.SEARCH_DOWN, str_addr)
                succ, names = check_hasstr_v2(data_addr, all_handler_addr)
                if(succ):
                    entry["possible_name"].extend(filter_wrong_str(names))
        entry["possible_name"] = list(set(entry["possible_name"]))
        
    return handlers


class FuncCallCollector(ida_hexrays.ctree_visitor_t):
    def __init__(self):
        ida_hexrays.ctree_visitor_t.__init__(self, ida_hexrays.CV_FAST)
        self.call_exprs = []

    def visit_expr(self, e):
        if e.op == ida_hexrays.cot_call:
            self.call_exprs.append(e)

        # 返回0以便于继续访问（如果返回1，访问就在这里停止）
        return 0

def get_successor_blocks(addr):
    """
    获取给定地址所在基本块的后继基本块的地址
    
    Args:
        addr (int): 给定的地址
    
    Returns:
        list: 后继基本块的地址列表
    """
    func = ida_funcs.get_func(addr)
    if not func:
        print("err1")
        return []
    
    blocks = idaapi.FlowChart(func, flags=idaapi.FC_PREDS)
    if not blocks:
        print("err2")
        return []
    
    successors = []
    addr_block = None
    for block in blocks:
        if addr >= block.start_ea and addr < block.end_ea:
            addr_block = block
    if addr_block is None:
        print("err3")
        return []
        
    for succ in addr_block.succs():
        successors.append(succ)
    
    return successors

def check_block_for_call(block, call_addr):
    """
    检查给定基本块是否包含对指定地址的调用
    
    Args:
        block_addr (int): 基本块地址
        call_addr (int): 调用地址
        
    Returns:
        bool: 如果包含对指定地址的调用,返回 True,否则返回 False
    """
    if call_addr > block.start_ea and call_addr < block.end_ea:
        return True
    return False



def has_call_to(func, target, handler_func_addr):
    addrs = []
    try:
        f = ida_hexrays.decompile(func)
        if not f:
            print("unable to decompile")
            return [], False
    except:
        print("unable to decompile")
        return [], False
    v = FuncCallCollector()
    v.apply_to_exprs(f.body, None)
    
    # 收集target为
    
    for call_expr in v.call_exprs:
        called_func_expr = call_expr.x
        if called_func_expr.op == ida_hexrays.cot_obj:
            addr = called_func_expr.obj_ea
            if addr == target:
                addrs.append(call_expr.ea)
    
    has_handler_func_block = []
    for addr in addrs:
        succs = get_successor_blocks(addr)
        for succ in succs:
            has_call = check_block_for_call(succ, handler_func_addr)
            if(has_call is True):
                has_handler_func_block.append(succ)
                
    str_pattern = r'"([^"]*)"'
    strcmp_like_pattern = r'\b(strcmp|strncmp|strncasecmp|strcasecmp|stricasecmp|strstr|stristr|strcasestr|strncasestr)\b'
    found_strs = []
    for item in has_handler_func_block:
        for pref in item.preds():
            curr_addr = pref.start_ea
            tmp_strs = []
            found_strcmp_like = False
            while curr_addr < pref.end_ea:
                disasm = idc.GetDisasm(curr_addr)
                # print(disasm)
                has_str = re.search(str_pattern, idc.GetDisasm(curr_addr))
                has_strcmp_like = re.search(strcmp_like_pattern, idc.GetDisasm(curr_addr))
                if has_str is not None:
                    tmp_strs.append(has_str.group())
                if has_strcmp_like is not None:
                    found_strcmp_like = True
                curr_addr = idc.next_head(curr_addr, pref.end_ea)
    
            if found_strcmp_like is False or tmp_strs == []:
                continue

            else:
                for item in tmp_strs:
                    if '%' in item or 'haystack' in item or ' ' in item:
                        continue
                item = item.replace("\"","")
                found_strs.append(item)
    if len(found_strs) == 0:
        return [], False
    
    return found_strs, True





def is_wrapped_by_strcmp_like(addr):
    def get_func_by_name(target_name):
        for func in idautils.Functions():
            fname = idc.get_func_name(func)
            if fname == target_name:
                return func
            
    addr = int(addr, 16)
    ref_list = list(idautils.CodeRefsTo(addr, 0))
    if(len(ref_list) > 5):
        return []
    
    constant_list = []
    for item in ref_list:
        ref_func = idaapi.get_func(item)
        if(ref_func):
            for strline_func in ["strcmp", "strncmp", "strncasecmp", "stricasecmp", "strstr", "stristr", "strcasestr", "strncasestr"]:
                strs, succ = has_call_to(ref_func, get_func_by_name(strline_func), item)
                if succ == True:
                    constant_list.extend(strs)
                        
    return list(set(constant_list))


def get_name_from_guard(handlers):
    for item in handlers:
        if(len(item["possible_name"]) > 0):
            continue
        addrs = item["func_addr"]
        for addr in addrs:
            
            constant_str = is_wrapped_by_strcmp_like(addr)
            if len(constant_str) > 0:
                item["possible_name"].extend(constant_str) 
                
    return handlers
        