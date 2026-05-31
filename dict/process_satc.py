import idaapi
import idautils
import idc
import idaapi
from collections import Counter

source_func = 0

if(idaapi.get_segm_by_name(".text")):
        text_seg_start = idaapi.get_segm_by_name(".text").start_ea
        text_seg_end = idaapi.get_segm_by_name(".text").end_ea
elif(idaapi.get_segm_by_name("LOAD")):
        text_seg_start = idaapi.get_segm_by_name("LOAD").start_ea
        text_seg_end = idaapi.get_segm_by_name("LOAD").end_ea

def count_elements(input_list):
    return Counter(input_list)


def search_str(search_string):
    found_list = {}
    search_string = "\""+search_string+"\""
    str_addr = idc.find_binary(text_seg_start, idaapi.SEARCH_DOWN ,search_string)
    if str_addr != idaapi.BADADDR:
        print(f"找到字符串{search_string}在: {hex(str_addr)}")
        
        # 获取交叉引用
        xrefs = list(idautils.XrefsTo(str_addr))
        if not xrefs:
            print("没有找到交叉引用")
            
            
        found_list["string"] = search_string
        found_case = []
        for xref in xrefs:
            print("交叉引用在: 0x{:x}".format(xref.frm))
            found_case.append(hex(xref.frm))
            
            # 获取包含交叉引用地址的函数
            func = idaapi.get_func(xref.frm)
            if func is None:
                continue
            else:
                print("函数在: 0x{:x} to 0x{:x}".format(func.start_ea, func.end_ea))
        found_list["refs"] = found_case
    else:
        print(f"字符串{search_string}不存在")
        
    return found_list


def filtersource_name(func_case):
    blacklist = ['strcmp', 'strncmp', 'strcasecmp', 'strstr']
    result = []
    for func_addr in func_case:
        if(idc.get_func_name(int(func_addr, 16)) in blacklist):
            continue
        result.append(func_addr)
        
    return result
    
def get_source(satc_result):
    satc_keys = []
    with open(satc_result, "r", encoding="utf-8") as satc_file:
        for line in satc_file:
            satc_keys.append(line.strip('\n'))
    
        
    keys_dict = []
    for key in satc_keys:
        search_result = search_str(key)
        if search_result:
            if len(search_result["refs"]) > 0:
                keys_dict.append(search_str(key))
                
    probable_sources = []

    for keyinfo in keys_dict:
        for refaddr in keyinfo["refs"]:
            for bias in range(0, 0x18):
                target_addr = int(refaddr, 16)+bias
                mnem = idc.print_insn_mnem(target_addr)
                mnem = mnem.lower()
                if(mnem in ['call', 'bl', 'jal']):
                    called_addr = idc.get_operand_value(target_addr, 0)
                    # print(hex(called_addr))
                    probable_sources.append(hex(called_addr))
                if(mnem in ['jalr']):
                    found_target = 0
                    reg_num = idc.get_operand_value(target_addr, 1)
                    # print(reg_num)
                    for step in range(4, 0x20, 4):
                        before_ea = target_addr - step
                        # print(idc.print_insn_mnem(before_ea))
                        if(idc.print_insn_mnem(before_ea) == 'la' and idc.get_operand_value(before_ea, 0) == reg_num):
                            found_target = 1
                            called_addr = idc.get_operand_value(before_ea, 1)
                            probable_sources.append(hex(called_addr))
                        elif(idc.print_insn_mnem(before_ea) == 'move' and idc.get_operand_value(before_ea, 0) == reg_num):
                            reg_num = idc.get_operand_value(before_ea, 1)
                            
    print(count_elements(probable_sources))
    # probable_sources = list(set(probable_sources))               
    # print(probable_sources)

    # step1: 进一步filter，去除库函数等

    filter1_result = filtersource_name(probable_sources)
    print("after filter 1")
    print(count_elements(filter1_result))
    ans = []
    ans.append(int(count_elements(filter1_result).most_common(1)[0][0], 16))
    return ans



    
