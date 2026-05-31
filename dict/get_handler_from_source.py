import idaapi
import idautils
import idc
from collections import Counter 
# source=[0x1e55440]





def up_expand_name(candidate_handlers):
    expand_ref_list_list = []
    for con in candidate_handlers:
        expand_ref_list = []
        addr = int(con["func_addr"], 16)
        # print("current addr ", con["func_addr"])
        expanded_ref = []
        expanded_ref.append(hex(addr))
        for ref in idautils.XrefsTo(addr, idaapi.XREF_FAR):
            # print("     frm:", hex(ref.frm))
            ref_func = idaapi.get_func(ref.frm)
            if(ref_func):
                expanded_ref.append(hex(ref_func.start_ea))
                expand_ref_list.append(hex(ref_func.start_ea))
        expanded_ref = list(set(expanded_ref))
        expand_ref_list = list(set(expand_ref_list))
        con["func_addr"] = expanded_ref
        # print(con["func_addr"])
        expand_ref_list_list.append(expand_ref_list)
        
    total_counter = Counter()
    for lst in expand_ref_list_list:
        counter = Counter(lst)
        total_counter.update(counter)
        
    to_remove = []
    len_handler = len(candidate_handlers)
    for key, value in total_counter.items():
        print(f"up_expand: {key}, Count: {value}")
        if(value > 0.2*len_handler):
            to_remove.append(key)
            
    for item_remove in to_remove:
        print("maybe dispatch func: ", item_remove)
        for cand in candidate_handlers:
            if item_remove in cand["func_addr"]:
                cand["func_addr"].remove(item_remove)
    
    
    return candidate_handlers
        
        
def down_expand_name(candidate_handlers, source):
    
    def is_func_called(caller_ea, target_ea_case):
        for instr in idautils.FuncItems(caller_ea):
            for called_ea in idautils.CodeRefsFrom(instr, 0):
                for target_ea in target_ea_case:
                    if called_ea == target_ea:
                        return True
        return False
    
    def get_called_funcs(func_ea):
        called = []
        for instr in idautils.FuncItems(func_ea):
            for called_ea in idautils.CodeRefsFrom(instr, 0):
                if idaapi.get_func(called_ea):  # 检查目标是一个函数
                    # 检查目标调用了source函数
                    if(is_func_called(called_ea, source)):
                        if called_ea not in called:
                            called.append(hex(called_ea))
        return called
    for con in candidate_handlers:
        to_addon = []
        for addr in con["func_addr"]:
            num_addr = int(addr, 16)
            to_addon += get_called_funcs(num_addr)
        con["func_addr"] += list(set(to_addon))
        
    for con in candidate_handlers:
        flitered = []
        for addr in con["func_addr"]:
            addr_num = int(addr, 16)
            if(idaapi.get_func(addr_num).start_ea == addr_num):
                flitered.append(hex(addr_num))
        con["func_addr"] = flitered
    
    return candidate_handlers

    
            
def find_callers_name(func_addr_case):
    callers = []
    for func_addr in func_addr_case:
        for addr in idautils.CodeRefsTo(func_addr, 0):
            has_found = 0
            funcname = idc.get_func_name(addr)
            funcaddr = idaapi.get_func(addr)
            if funcaddr:
                caller = {}
                caller["possible_name"] = funcname
                caller["func_addr"] = hex(funcaddr.start_ea)
                for con in callers:
                    if(con["possible_name"] == funcname):
                        has_found = 1
                if(has_found == 0):
                    callers.append(caller)

    return callers 
    
   
   
def find_handlers(source_case):
    handler_funcs = []
    handlers = []
    for source in source_case:
        for addr in idautils.CodeRefsTo(source, 0):
            funcaddr = idaapi.get_func(addr)
            if funcaddr:
                if funcaddr in handler_funcs:
                    continue
                handler = {}
                handler["func_addr"] = hex(funcaddr.start_ea)
                handlers.append(handler)
                handler_funcs.append(funcaddr)
    return handlers  
            

def transform_handlers(handlers):
    for item in handlers:
        append_list = []
        append_list.append(item["func_addr"])
        item["func_addr"] = append_list
        
    return handlers
   
   
   
                
def get_expand_handlers(source):
    handlers = []
    handlers = find_handlers(source)
    # handlers = up_expand_name(handlers)
    handlers = transform_handlers(handlers)
    print("before down_expand")
    print(handlers)
    handlers = down_expand_name(handlers, source)
    
    for con in handlers:
        con["func_addr"] = list(set(con["func_addr"]))
    
    # print(handlers)
    return handlers
          