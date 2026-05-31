import idautils
import idc
import idaapi
from collections import defaultdict
import json
import statistics
import ida_bytes
import ida_funcs
import ida_hexrays
import ida_segment

def find_strings():
    string_list = []
    for seg_ea in idautils.Segments():  # 遍历所有的段
        for string_ea in idautils.Strings():  # 遍历所有的字符串
            if idc.get_segm_start(string_ea.ea) == seg_ea:  # 过滤出属于当前段的字符串
                string_list.append((string_ea.ea, str(string_ea)))
    return string_list

def find_refs(addr):
    ref_list = []
    for ref in idautils.XrefsTo(addr):
        ref_list.append(ref.frm)
    if(len(ref_list)==1):
        for con in ref_list:
            for ref2 in idautils.XrefsTo(con):
                    ref_list.append(ref2.frm)
    return ref_list


def check_for_funptr(start, end):
    func_flag = 0
    func_addr = None
    for ea in range(start, end, 4):  # if your target architecture is 32-bit
        cgi_str_flag = 0
        cgi_block_size = 0
        if idaapi.get_str_type(ea) is not None and func_flag == 1:
            cgi_block_size = ea - start
            return func_addr
        addr2 = ida_bytes.get_dword(ea)
        if addr2 is not None:
            if idaapi.get_func(addr2) is not None:
                func_flag = 1
                func_addr = addr2
                           



def get_from_all_data():
    
    
    ptr_align = 0
    def fix_funcptr(func_ptr):
        ptr_align=0
        if(func_ptr % 4 != 0):
            # 找到距离当前最近的函数指针
            print("set ptr_align!!!!")
            ptr_align=1
            res = func_ptr % 4
            if res == 1:
                ptr_align = 1
                return func_ptr-1, ptr_align
            if res == 3:
                ptr_align = 1
                return func_ptr+1, ptr_align
            else:
                print("func has 2 choice,error,addr: " + hex(func_ptr))
                return func_ptr, ptr_align
        else:
            return func_ptr, ptr_align
    
    
    
    probable_funptr_str = [b'get', b'set', b'add', b'delete', b'restore', b'cgi']
    result = []
    result_dataaddr = []
    data_segm_start = 0
    data_segm_end = 0
    if(idaapi.get_segm_by_name(".data")):
        data_segm_start = idaapi.get_segm_by_name(".data").start_ea
        data_segm_end = idaapi.get_segm_by_name(".data").end_ea
    elif(idaapi.get_segm_by_name("LOAD")):
        for seg_ea in idautils.Segments():
            seg = ida_segment.getseg(seg_ea)
            if seg.sclass == 2:
                # class is 'data'
                data_length = seg.end_ea - seg.start_ea
                if data_length > data_segm_end - data_segm_start:
                    data_segm_start = seg.start_ea
                    data_segm_end = seg.end_ea
    func_step = None
    
    print("data_start: " + hex(data_segm_start))
    print("data_end: " + hex(data_segm_end))
    for ea in range(data_segm_start, data_segm_end, 4):
        MAX_funcptr_step = 0x20
        value = ida_bytes.get_dword(ea)
        prob = 0
        ida_bytes.create_strlit(ea, 0, idc.STRTYPE_C)
        
        if idaapi.get_str_type(value) is not None:
            
            content = idc.get_strlit_contents(value)
            if content is None:
                if idaapi.get_str_type(ea) is not None:
                    content2 = idc.get_strlit_contents(ea)
                    if content2 is not None:
                        content = content2
                    else:
                        continue
            lower_word = content.lower()
            for ptrstr in probable_funptr_str:
                if(lower_word.find(ptrstr) != -1):
                    prob = 1
            if(len(lower_word)<30):
                found_funptr = 0
                for step in range(4, MAX_funcptr_step, 4):
                    now_addr = ea + step
                    now_store = ida_bytes.get_dword(now_addr)
                    if(idc.get_segm_name(now_store) != "" and (idc.get_segm_name(now_store).find("text") != None or idc.get_segm_name(now_store).find("LOAD") != None)):
                        now_store, tmp_ptr_align = fix_funcptr(now_store)
                        ptr_align = max(tmp_ptr_align, ptr_align)
                        add_result = ida_funcs.add_func(now_store)
                        print(f"try to add function {hex(now_store)} , result={add_result}")
                    print(f"{hex(now_addr)}   now store: {hex(now_store)}")

                    if idaapi.get_func(now_store) is not None:
                        func_step = step

                        print(f"Address: {hex(ea)}, Value: {content}, maybe have func ptr at {hex(now_store)}")
                        # result[hex(ea)].append(hex(now_store))
                        result.append(hex(now_store))
                        result_dataaddr.append(now_addr)
                        found_funptr = 1
                        continue
                    
                    else:
                        continue
                if(found_funptr == 0):
                    for step in range(-MAX_funcptr_step, 4 , 4):    
                        now_addr = ea + step
                        now_store = ida_bytes.get_dword(now_addr)
                        if(idc.get_segm_name(now_store) != "" and (idc.get_segm_name(now_store).find("text") != None or idc.get_segm_name(now_store).find("LOAD") != None)):
                            now_store, tmp_ptr_align = fix_funcptr(now_store)
                            ptr_align = max(tmp_ptr_align, ptr_align)
                            add_result = ida_funcs.add_func(now_store)
                            print(f"try to add function {hex(now_store)} , result={add_result}")
                        print("ea " + hex(ea), " now addr " + hex(now_addr), " now store " + hex(now_store))
                        if idaapi.get_func(now_store) is not None:
                            func_step = step
                            print(f"Address: {hex(ea)}, Value: {content}, maybe have func ptr at {hex(now_store)}")
                            result.append(hex(now_store))
                            result_dataaddr.append(now_addr)
                            found_funptr = 1
                            continue               
    
    # return list(set(result)), list(set(result_dataaddr))
    return list(set(result)), ptr_align
                        
                        
                        
                        
def is_extern(func_ea):
    for seg_ea in idautils.Segments():
        if idc.get_segm_name(seg_ea) == "extern":
            start_ea = idc.get_segm_start(seg_ea)
            end_ea = idc.get_segm_end(seg_ea)
            for ea in range(start_ea, end_ea, 4): # assuming 32-bit pointers
                if ea == func_ea:
                    return True
    return False


                                                
SOURCES=['get_cgi', 'websgetvar', 'WebsGetVar','boaGetVar', 'cgi_value',
             'cgiGetValue', 'cgiGetValueByName', 'cgiGetValueByNameSafe',
             'CMM_GetStr', 'config_get', 'cwmp_getValueByName', 'device_get_string_value',
             'find_val', 'get_value_from_list', 'webcgi_get', 'WebsGetVar_chkbuf',
             'req_get_cstream_var', 'json_object_object_get_ex', 'get_cgi_json']
                                                                                                             
def get_named_sources():
    

    found_funcs = []

    for func_ea in idautils.Functions():
        func_name = idaapi.get_func_name(func_ea)
        if func_name in SOURCES:
            found_funcs.append(hex(func_ea))

    return found_funcs
                         
                        
                        



CMP_FUNCS=('strcmp', 'strncmp', 'strstr')
LOOP_KEYWORDS = ('for', 'while', 'do')


def has_keyword(line, group_func):
    line = line.lower()
    for con in group_func:
        if(line.find(con.lower()) != -1):
            return True
    return False
            

def mips_get_probable_sources(results):
    probable_sources = []
    count_dict = defaultdict(int)
    
    for func_ea in results:
        function = idaapi.get_func(int(func_ea, 16))
        call_list = []
        print(count_dict)
        if function:
            print(f"analyze function {func_ea}")
            for ea in idautils.FuncItems(function.start_ea):
                if idc.print_insn_mnem(ea) == 'jalr':
                    reg_num = idc.get_operand_value(ea, 1)
                    for step in range(4, 0x20, 4):
                        before_ea = ea - step
                        if(idc.print_insn_mnem(before_ea) == 'la' and idc.get_operand_value(before_ea, 0) == reg_num):
                            func_addr = idc.get_operand_value(before_ea, 1)
                            func_name = idc.get_name(func_addr)
                            print(f"Function called at {hex(before_ea)}, name: {func_name}")
                            call_list.append(func_addr)
                            if has_keyword(func_name,SOURCES):
                                count_dict[hex(func_addr)] += 1
                                continue
                            
                            if not is_extern(func_addr):
                                try:
                                    cfunc = idaapi.decompile(func_addr)
                                    if not cfunc:
                                        continue
                                    else:
                                        loop_stack = []
                                        for line in str(cfunc).splitlines():
                                            if(has_keyword(line, LOOP_KEYWORDS)):
                                                loop_stack.append(True)
                                            if '}' in line and loop_stack:
                                                loop_stack.pop()
                                            if(has_keyword(line, CMP_FUNCS)):
                                                if loop_stack:
                                                    print(f"function {hex(func_addr)} is called inside loop")
                                                    count_dict[hex(func_addr)] += 1
                                                else:
                                                    continue 
                                except:
                                    continue
                elif idc.print_insn_mnem(ea) == 'jal':
                    func_addr = idc.get_operand_value(ea, 0)
                    func_name = idc.get_name(func_addr)
                    print(f"Function called at {hex(func_addr)}, name: {func_name}")
                    call_list.append(func_addr)
                    if has_keyword(func_name,SOURCES):
                        count_dict[hex(func_addr)] += 1
                        continue
                    
                    if not is_extern(func_addr):
                        try:
                            cfunc = idaapi.decompile(func_addr)
                            if not cfunc:
                                continue
                            else:
                                maybe_sourcefunc = idaapi.get_func(func_addr)
                                if(maybe_sourcefunc.end_ea - maybe_sourcefunc.start_ea > 500):
                                    continue
                                loop_stack = []
                                for line in str(cfunc).splitlines():
                                    if(has_keyword(line, LOOP_KEYWORDS)):
                                        loop_stack.append(True)
                                    if '}' in line and loop_stack:
                                        loop_stack.pop()
                                    if(has_keyword(line, CMP_FUNCS)):
                                        if loop_stack:
                                            print(f"function {hex(func_addr)} is called inside loop")
                                            count_dict[hex(func_addr)] += 1
                                            continue
                                if "hsearch" in str(cfunc):
                                    count_dict[hex(func_addr)] += 1
                        except:
                            continue 
    return count_dict
                                
                
                            


                            
def arm_get_probable_sources(results):
    probable_sources = []
    count_dict = defaultdict(int)
    
    for func_ea in results:
        function = idaapi.get_func(int(func_ea, 16))
        call_list = []
        if function:
            #print(f"analyze function {func_ea}")
            for ea in idautils.FuncItems(function.start_ea):
                if idc.print_insn_mnem(ea) in ('BL', 'BLX'):
                    func_addr = idc.get_operand_value(ea, 0)
                    func_name = idc.get_name(func_addr)
                    call_list.append(func_addr)
                    if has_keyword(func_name,SOURCES):
                        probable_sources.append((func_name, func_addr))
                        count_dict[hex(func_addr)] += 1
                        continue
                    
                    if not is_extern(func_addr):
                        if ('nvram' in idc.get_func_name(func_addr).lower()):
                            continue
                        try:
                            cfunc = idaapi.decompile(func_addr)
                            if not cfunc:
                                continue
                            else:
                                maybe_sourcefunc = idaapi.get_func(func_addr)
                                if(maybe_sourcefunc.end_ea - maybe_sourcefunc.start_ea > 500):
                                    continue
                                
                                loop_stack = []
                                for line in str(cfunc).splitlines():
                                    if(has_keyword(line, LOOP_KEYWORDS)):
                                        loop_stack.append(True)
                                    if '}' in line and loop_stack:
                                        loop_stack.pop()
                                    if(has_keyword(line, CMP_FUNCS)):
                                        if loop_stack:
                                            # print(f"function {hex(func_addr)} is called inside loop")
                                            count_dict[hex(func_addr)] += 1
                                            continue
                                if "hsearch" in str(cfunc):
                                    count_dict[hex(func_addr)] += 1
                                
                                
                        except:
                            continue
    return count_dict
                                            
                                
                                               
def get_sources_rank(sources_dict):

    sorted_items = sorted(sources_dict.items(), key=lambda item: item[1], reverse=True)
    return  sorted_items  

                          
def pretty_print_json(dict_obj):
    pretty_json = json.dumps(dict_obj, indent=4, ensure_ascii=False)
    print(pretty_json)              
                    
def get_sources_1():
    sources = []         
    info = idaapi.get_inf_structure()
    result = None
    sorted_dict = None
    print(info.procName)
    if info.procName == "ARM" or info.procName == "ARMB":
        result, ptr_align = get_from_all_data()
        print(result)
        probable_sources = arm_get_probable_sources(result)
        # print(probable_sources)
        sorted_dict = get_sources_rank(probable_sources)
        print("sorted dict")
        print(sorted_dict)
        if sorted_dict != []:
            sources.append(sorted_dict[0][0])
            if(len(sorted_dict) > 1 and sorted_dict[1][1] > 0.5*sorted_dict[0][1]):
                sources.append(sorted_dict[1][0])
        named_sources = get_named_sources()
        if(named_sources != []):
            sources.extend(named_sources)
        print("sources before combine")
        print(sources)
        return list(set(sources)), ptr_align
    elif info.procName == "mipsl" or info.procName == "mipsb":
        result, ptr_align = get_from_all_data()
        # print(result)
        probable_sources = mips_get_probable_sources(result)
        sorted_dict = get_sources_rank(probable_sources)
        print("sorted dict")
        print(sorted_dict)
        if sorted_dict != []:
            sources.append(sorted_dict[0][0])
            if(len(sorted_dict) > 1):
                sources.append(sorted_dict[1][0])
        named_sources = get_named_sources()
        if(named_sources != []):
            sources.extend(named_sources)
        return list(set(sources)), ptr_align
        

REF_LIMIT=40
def get_sources_2(sources):
    return_wrap = []
    for item in sources:
        wrappers = []
        addr = int(item, 16)
        for ref in idautils.XrefsTo(addr, idaapi.XREF_ALL):
            func = idaapi.get_func(ref.frm)
            if func:
                func_item = {}
                func_item["addr"] = func.start_ea
                wrappers.append(func_item)
        for wrap in wrappers:
            wrap["cnt"] = 0
            for ref in idautils.XrefsTo(wrap["addr"], idaapi.XREF_ALL):
                wrap["cnt"] += 1
                
        for wrap in wrappers:
            if(wrap["cnt"] > REF_LIMIT):
                return_wrap.append(hex(wrap["addr"])) 
    return return_wrap
 
 
 
def get_type_info(target_func_addr):
    try:
        cfunc = idaapi.decompile(target_func_addr)
        if not cfunc:
            return "unknown"
        if "json" in str(cfunc).lower():
            return "json"
        else:
            return "normal"
        
    except:
        return "unknown"
        
    
def get_paraminfo(target_func_addr):
    
    def count_func_calls(target_func_addr):
        callers = []
        for addr in idautils.CodeRefsTo(target_func_addr, 0):
            has_found = 0
            funcname = idc.get_func_name(addr)
            funcaddr = idaapi.get_func(addr)
            if funcaddr:
                found = 0
                for con in callers:
                    if(con["possible_name"] == funcname):
                        caller["times"] += 1
                        caller["call_addr"].append(hex(addr))
                        found = 1
                        continue
                if(found == 0):  
                    caller = {}
                    caller["call_addr"] = []
                    caller["times"] = 1
                    caller["possible_name"] = funcname
                    caller["func_addr"] = hex(funcaddr.start_ea)  
                    caller["call_addr"].append(hex(addr))          
                    callers.append(caller)
    
        return sorted(callers, key=lambda d: d["times"], reverse=True)
  
        
    
    def check_arg_written(maxcall_item, target_func_addr):
        arg = []
        arg.append(-1)
        for call_addr_hex in maxcall_item["call_addr"]:

            call_addr = int(call_addr_hex, 16)
            
            func_tinfo = idaapi.tinfo_t()
            idaapi.get_tinfo(func_tinfo, target_func_addr)
            idaapi.apply_callee_tinfo(call_addr, func_tinfo)
            

            call_args = idaapi.get_arg_addrs(call_addr)
            if(call_args and len(call_args) > 2):
                for i in range(2, len(call_args)):
                    arg.append(i)
        return list(set(arg))
                
            
                    
                    
                

    count_item = count_func_calls(target_func_addr)
    print("now check " + hex(target_func_addr) + "for param info")
    if len(count_item) == 0:
        return [-1]
    max_item = count_item[0]
    return check_arg_written(max_item, target_func_addr)
    
    
def filter_nvram(stage_1_source):
    ret_source = []
    for item in stage_1_source:
        source_addr = int(item, 16)
        if("nvram" in idaapi.get_name(source_addr).lower()):
            continue
        try:
            decompiled = str(ida_hexrays.decompile(source_addr))
        except Exception as e:
            decompiled="null"
        if "nvram" in decompiled:
            continue
        ret_source.append(item)
    if(len(ret_source) > 0):
        return ret_source
    else:
        return stage_1_source
        
    
def get_source_info(sources):
    bin_info = {}
    bin_info["sources_param"] = []
    for source_addr in sources:
        source_info = {}
        source_info["addr"] = source_addr
        source_info["param_info"] = get_paraminfo(source_addr)
        source_info["type_info"] = get_type_info(source_addr)
        bin_info["sources_param"].append(source_info)
    return bin_info
    
    
def get_source_by_structure():
    
    stage_1_source, func_ptr_align = get_sources_1()
    print("get_sources_1 finish, func_ptr_align="+str(func_ptr_align))
    
    
    stage_1_source = filter_nvram(stage_1_source)
    
    stage_2_source = get_sources_2(stage_1_source)
    sources = list(set(stage_1_source + stage_2_source))
    print("stare 1 sources=" + str(sources))
    
    sources_int = [int(item,16) for item in sources]
    
    

    return sources_int,  func_ptr_align