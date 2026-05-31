import idautils
import idc
import idaapi
from collections import defaultdict
import json
import statistics
import ida_bytes
import ida_funcs
import ida_hexrays
import re


def filter_by_name(sources):
    BLACK_INLIST = ["set", "match", "nvram", "send", "error", "uci", "log", "perror", "error", "_system", "put"]
    ret_list = []
    for item in sources:
        found_black=0
        name = idc.get_func_name(item)
        print(name)
        for black in BLACK_INLIST:
            if(black in name.lower()):
                print("reject " + name)
                found_black=1
        if(found_black==0):
            ret_list.append(item)

    return ret_list

def has_keyword(line, group_func):
    line = line.lower()
    for con in group_func:
        if(line.find(con.lower()) != -1):
            return True
    return False

def get_sources_by_empty():
    # 获取所有函数地址
    all_func = []
    BLACKLIST = [
    "strcmp", "strcasecmp", "strstr", "strncmp", "strncasecmp", "strnstr",
    "stristr", "stricasecmp", "memset", "printf", "sprintf", "atoi", "fopen",
    "fopen64", "access", "snprintf", "strcpy", "strtok", "strcat", "strlen",
    "system", "fgets", "memcmp", "memcpy", "strncpy", "malloc", "sleep", "free",
    "fclose", "close", "popen", "fread", "strchr", "unlink", "fscanf",
    "nvram_get", "acos_nvram_set", "fputs", "time", "plcose", "puts", "write",
    "read", "fprintf", "setenv", "fflush", "socket", "inet_ntoa", "eval",
    "fwrite", "putchar", "ioctl", "strlcpy", "open", "stricmp", "sscanf",
    "strlcat", "strncat", "strtoul", "strrchr", "strdup", "strtok_r",
    "strerror", "strspn", "strcspn", "vprintf", "vfprintf", "vsprintf",
    "vsnprintf", "vscanf", "vfscanf", "vsscanf", "ferror", "feof", "pclose",
    "realloc", "usleep", "connect", "inet_ntoa", "open64", "strsep", "getpid"]
    BLACK_INLIST = ["set", "match", "nvram", "send", "error", "uci", "log", "perror", "error", "_system", "response"]
    
    func_list = idautils.Functions()
    for func in func_list:
        found_inlist=0
        name = idc.get_func_name(func)
        if name.lower() in BLACKLIST:
            continue
        for item in BLACK_INLIST:
            if(item in name.lower()):
                found_inlist = 1
        if(found_inlist):
            continue
        func_dict = []
        func_dict.append(name)
        func_dict.append(func)
        
        all_func.append(func_dict)
        
    return all_func


def get_sources_2(sources):
    REF_LIMIT=40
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




def is_extern(func_ea):
    for seg_ea in idautils.Segments():
        if idc.get_segm_name(seg_ea) == "extern":
            start_ea = idc.get_segm_start(seg_ea)
            end_ea = idc.get_segm_end(seg_ea)
            for ea in range(start_ea, end_ea, 4): # assuming 32-bit pointers
                if ea == func_ea:
                    return True
    return False


def exclude_extern(all_func):
    return_list = []
    for item in all_func:
        if(is_extern(item[1])):
            continue
        return_list.append(item)
    return return_list


def select_by_size(all_func):
    return_list = []
    

def filter_by_size(all_func):
    def get_funcsize(func):
        return func.end_ea - func.start_ea
    
    return_list = []
    for item in all_func:
        if(get_funcsize(ida_funcs.get_func(item[1])) > 500):
            continue
        return_list.append(item) 
    return return_list


def filter_by_call_times(all_func):
    def find_function_callers(func_addr):
        """
        找出调用给定函数的所有函数
        
        参数:
        func_addr (int) - 被调用函数的地址
        
        返回:
        list - 调用给定函数的函数地址列表
        """
        callers = []
        
        # 遍历所有函数
        for func_ea in idautils.Functions():
            func = idaapi.get_func(func_ea)
            
            # 遍历函数中的所有交叉引用
            for ref in idautils.CodeRefsTo(func_addr, 0):
                # 检查引用是否在当前函数内
                if func.start_ea <= ref < func.end_ea:
                    callers.append(func_ea)
                    break # 一个函数只计算一次
        
        return callers
        
    def find_function_calltimes(func_addr):
        """
        找出函数调用的次数
        
        参数:
        func_addr (int) - 被调用函数的地址
        
        返回:
        num - 调用给定函数的次数
        """
        callers = []
        
        # 遍历所有函数
        for func_ea in idautils.Functions():
            func = idaapi.get_func(func_ea)
            
            # 遍历函数中的所有交叉引用
            return len(list(idautils.XrefsTo(func_addr, 0)))
            
    def arrange_cal_score(func_addr):
        def sort_key(item):
            return -(item[3]+item[2]*3)
        
        sorted_lists = sorted(func_addr, key=sort_key)
        return sorted_lists
            
        
    for item in all_func:
        caller_list = find_function_callers(item[1])
        if(len(caller_list) != 0):
            print(hex(item[1]))
            item.append(len(caller_list)) #调用它的函数的个数,index=2
            item.append(find_function_calltimes(item[1])) # 调用它的次数, index=3
        else:
            item.append(0)
            item.append(0)

    
    all_func=arrange_cal_score(all_func)
    if(len(all_func) > 30):
        return all_func[0:30]
    else:
        return all_func



def filter_by_constant_arg(all_func):
    def arrange_cal_score(func_addr):
        def sort_key(item):
            if(item[4] == 0):
                return 0
            return -(item[3]+item[2]*3+item[4])
        
        sorted_lists = sorted(func_addr, key=sort_key)
        return sorted_lists
    
    def find_call_has_constant_arg(func, name):
        has_constant_cnt = 0
        caled_item = []
        for item in idautils.XrefsTo(func, 0):
            func_ea = ida_funcs.get_func(item.frm)
            if func_ea in caled_item:
                continue
            caled_item.append(func_ea)
            try:
                cfunc = ida_hexrays.decompile(item.frm)
            except Exception as e:
                print("decompile error, reason " + str(e))
                continue
            pattern_name = rf'{name}\('
            print(pattern_name)
            pattern_str_constant = '".*"'
            for line in str(cfunc).split("\n"):
                if re.search(pattern_name, line):
                    if re.search(pattern_str_constant, line):
                        has_constant_cnt += 1 
        return has_constant_cnt

    for item in all_func:
        print("check " + hex(item[1]))
        constant_times = find_call_has_constant_arg(item[1], item[0])
        item.append(constant_times) # index=4
            
    return arrange_cal_score(all_func)



def filter_by_loop_structure(all_func):
    special_keyfunc = ['get_cgi', 'websgetvar', 'WebsGetVar','boaGetVar', 'cgi_value',
             'cgiGetValue', 'cgiGetValueByName', 'cgiGetValueByNameSafe',
             'CMM_GetStr', 'config_get', 'cwmp_getValueByName', 'device_get_string_value',
             'find_val', 'get_value_from_list', 'webcgi_get', 'WebsGetVar_chkbuf',
             'req_get_cstream_var', 'json_object_object_get_ex', 'get_cgi_json', 'hsearch']
    def is_func_called(caller_ea, target_ea_case):
        for instr in idautils.FuncItems(caller_ea):
            for called_ea in idautils.CodeRefsFrom(instr, 0):
                for target_ea in target_ea_case:
                    if called_ea == target_ea:
                        return True
        return False
    
    def get_called_names(func_ea):
        called_names = []
        for instr in idautils.FuncItems(func_ea):
            for called_ea in idautils.CodeRefsFrom(instr, 0):
                call_func = idaapi.get_func(called_ea)
                if call_func:  # 检查目标是一个函数
                    called_names.append(idc.get_func_name(call_func.start_ea))
        return called_names
    
    def has_loop_with_strcmp_like(func_addr):
        CMP_FUNCS=('strcmp', 'strncmp', 'strstr')
        LOOP_KEYWORDS = ('for', 'while', 'do')
        try:
            cfunc = idaapi.decompile(func_addr)
            if not cfunc:
                return 1
            else:
                loop_stack = []
                for line in str(cfunc).splitlines():
                    if(has_keyword(line, LOOP_KEYWORDS)):
                        loop_stack.append(True)
                    if '{' in line and loop_stack:
                        loop_stack.append(True)
                    if '}' in line and loop_stack:
                        loop_stack.pop()
                    if(has_keyword(line, CMP_FUNCS)):
                        if loop_stack:
                            print(f"function {hex(func_addr)} is called inside loop")
                            return 1
                        else:
                            continue 
        except:
            return 1
        return 0
    
    
    result = []
    for item in all_func:
        found_callee_special = 0
        if(is_extern(item[1])):
            result.append(item)
            continue
        
        # 不是extern,检查函数名称是否是特殊的
        if(item[0] in special_keyfunc):
            result.append(item)
            continue
            
        # 获取当前函数中所有调用的函数的名称是否有特殊的
        call_funcnames = get_called_names(item[1]) 
        for name in call_funcnames:
            if name in special_keyfunc:
                found_callee_special = 1
        if found_callee_special == 1:
            result.append(name)
            continue
        
    return result
            

def get_source_by_all():
    all_func = get_sources_by_empty() 
    all_func = filter_by_call_times(all_func)
    all_func = filter_by_constant_arg(all_func) # 调用位置是否传递了常量参数
    sources_candidate = all_func[0:2]
    print("get source from all")
    print(sources_candidate)
    return_sources = [item[1] for item in sources_candidate]
    expanded_sources = get_sources_2([hex(item) for item in return_sources])
    expanded_sources = [int(item, 16) for item in expanded_sources]
    expanded_sources.extend(return_sources)
    expanded_sources = list(set(expanded_sources))
    print(expanded_sources)
    
    last_sources = filter_by_name(expanded_sources)
    return last_sources










