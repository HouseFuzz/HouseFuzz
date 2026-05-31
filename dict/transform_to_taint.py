
import idaapi
import idautils
import idc
from collections import Counter
from find_source_by_structure import is_extern
import ida_hexrays
import json
import os
import ida_funcs
from cfg_reachable import generate_blacklist, generate_graph
from miasm_rd_analysis import ida_dataflow_analysis_wrap, ida_decompiled_dataflow


class FuncCallCollector(ida_hexrays.ctree_visitor_t):
    def __init__(self):
        ida_hexrays.ctree_visitor_t.__init__(self, ida_hexrays.CV_FAST)
        self.call_exprs = []

    def visit_expr(self, e):
        if e.op == ida_hexrays.cot_call:
            self.call_exprs.append(e)

        # 返回0以便于继续访问（如果返回1，访问就在这里停止）
        return 0 

class Finder(object):
    # https://evilpan.com/2022/11/04/path-finder/
    def __init__(self):
        self.s1 = [] # main stack
        self.s2 = [] # neighbor stack
        self.visited = {}

    def get_neighbors(self, node):
        neighbors = set()
        for xref in idautils.CodeRefsTo(node, False):
            caller = ida_funcs.get_func(xref)
            if caller is None:
                return neighbors
            neighbors.add(caller.start_ea)
        return neighbors

    def build_dual(self, node):
        self.s1.append(node)
        self.visited[node] = True
        neighbors = self.get_neighbors(node)
        for n in list(neighbors):
            if self.visited.get(n) is True:
                neighbors.remove(n)
        self.s2.append(neighbors)
        # assert(len(self.s1) == len(self.s2))

    def cut_dual(self):
        self.s2.pop()
        node = self.s1.pop()
        self.visited[node] = False

    def find(self, source, sink):
        print("start searching path {:#x} -> {:#x}".format(source, sink))
        self.s1.clear()
        self.s2.clear()
        # build dual stack
        self.build_dual(sink)
        while len(self.s1) > 0:
            neighbors = self.s2.pop()
            if len(neighbors) > 0:
                new_node = neighbors.pop()
                self.s2.append(neighbors) # remains
                self.build_dual(new_node)
            else:
                # empty neighbors
                self.s2.append(None) # dummy
                self.cut_dual()
                continue
            if self.s1[-1] == source:
                # found a path
                yield list(reversed(self.s1))
                self.cut_dual()

# 判断起始地址为func的函数中是否有对地址为target的函数调用
def has_call_to(func, target):
    
    addrs = []
    addrs_full = []
    for item in target:
        addrs_full.append(item)
        
    func_addr = int(func, 16)
    try:
        f = ida_hexrays.decompile(func_addr)
        if not f:
            print("[has_call_to] unable to decompile, not func")
            return addrs_full, False
    except Exception as e:
        print("[has_call_to] decompile error")
        print(e)
        return addrs_full, False
    
    v = FuncCallCollector()
    v.apply_to_exprs(f.body, None)
    
    for call_expr in v.call_exprs:
        called_func_expr = call_expr.x
        if called_func_expr.op == ida_hexrays.cot_obj:
            addr = called_func_expr.obj_ea
            if addr in target:
                addrs.append(call_expr.ea)
            
    return addrs, True

def has_call_to_internal(func, target):
    
    addrs = []
    addrs_full = []
    for item in target:
        addrs_full.append(item)
        
    func_addr = int(func, 16)
    try:
        f = ida_hexrays.decompile(func_addr)
        if not f:
            print("[has_call_to_internal] unable to decompile, not func")
            return addrs_full, False
    except Exception as e:
        print("[has_call_to_internal] decompile error")
        print(e)
        return addrs_full, False
    
    v = FuncCallCollector()
    v.apply_to_exprs(f.body, None)
    
    for call_expr in v.call_exprs:
        called_func_expr = call_expr.x
        if called_func_expr.op == ida_hexrays.cot_obj:
            addr = called_func_expr.obj_ea
            if addr in target:
                addr_obj = []
                addr_obj.append(call_expr.ea) # call site
                addr_obj.append(addr) # target, aka. source 
                addrs.append(addr_obj)
            
    return addrs, True


def has_call_to_source_ghidra(func, target):
    called_target = []
    addrs_full = []
    for item in target:
        addrs_full.append(item)
        
    func_addr = int(func, 16)
    func_t = ida_funcs.get_func(func_addr)
    for item in target:
        for ref_ea in idautils.CodeRefsTo(item , False):
            if ref_ea > func_t.start_ea and ref_ea < func_t.end_ea:
                called_target.append(item)
                
    return called_target
    
    
def gen_sink_info(bin_info):
    sink_all = [
        {"type": "by_func_name", "name": "strcmp", "taint_positions": [0, 1], "extract_string_positions": [0, 1]},
        {"type": "by_func_name", "name": "strncmp", "taint_positions": [0, 1], "extract_string_positions": [0, 1]},
        {"type": "by_func_name", "name": "strcasecmp", "taint_positions": [0, 1], "extract_string_positions": [0, 1]},
        {"type": "by_func_name", "name": "strncasecmp", "taint_positions": [0, 1], "extract_string_positions": [0, 1]},
        {"type": "by_func_name", "name": "strstr", "taint_positions": [0, 1], "extract_string_positions": [0, 1]},
        {"type": "by_func_name", "name": "strsep", "taint_positions": [0], "extract_string_positions": [1]},
        {"type": "by_func_name", "name": "strcspn", "taint_positions": [0], "extract_string_positions": [1]},
        {"type": "by_func_name", "name": "strpbrk", "taint_positions": [0], "extract_string_positions": [1]},
        
        {"type": "by_func_name", "name": "strchr", "taint_positions": [0], "extract_integer_positions": [1]},
        {"type": "by_func_name", "name": "strrchr", "taint_positions": [0], "extract_integer_positions": [1]},
        
        {"type": "by_func_name", "name": "atoi", "taint_positions": [0]},
        {"type": "by_func_name", "name": "strtod", "taint_positions": [0]},
        {"type": "by_func_name", "name": "strtol", "taint_positions": [0]},
        {"type": "by_func_name", "name": "strtoul", "taint_positions": [0]}
    ]
    
    for sink_info in bin_info["sink"].get("url", []):
        url_dict = {}
        url_dict["type"] = "by_func_addr"
        url_dict["addr"] = int(sink_info, 16)
        url_dict["name"] = idc.get_name(int(sink_info, 16))
        url_dict["taint_positions"] = [0, 1, 2]
        sink_all.append(url_dict)
        
    for sink_info in bin_info["sink"].get("base64", []):
        url_dict = {}
        url_dict["type"] = "by_func_addr"
        url_dict["addr"] = int(sink_info, 16)
        url_dict["name"] = idc.get_name(int(sink_info, 16))
        url_dict["taint_positions"] = [0, 1, 2]
        sink_all.append(url_dict)
        
    return sink_all
    

def get_handler_maininfo(handler):
    info_dict = {}
    info_dict["possible_name"] = handler["possible_name"]
    info_dict["str_pool"] = handler["possible_values"]
    return info_dict



def save_dict_to_file(your_dict, filename):
    with open(filename, 'w') as f:
        json.dump(your_dict, f, indent=4)


def find_call_func(func_addr, target_name, max_depth, current_depth=0):
    
    if current_depth == max_depth:
        return False
    # 获取反编译信息
    

    
    if(is_extern(func_addr)):
        return False
    try:
        f = ida_hexrays.decompile(func_addr)
        if not f:
            print("return true because not f")
            return True
    except Exception as e:
        print("return true because decomp error")
        print(e)
        return True

    # 创建并运行访问器
    v = FuncCallCollector()
    v.apply_to_exprs(f.body, None)
    result = []

    for call_expr in v.call_exprs:
        called_func_expr = call_expr.x
        if called_func_expr.op == ida_hexrays.cot_obj:
            addr = called_func_expr.obj_ea
            func_name = idaapi.get_name(addr)  # 获取函数名
            if func_name == target_name:
                print("return true because find target")
                return True
            else:
                result.append(find_call_func(addr, max_depth, current_depth + 1))

    for item in result:
        if item is True:
            return True
    return False


def find_call_func_nodecomp(func_addr, target_addr):
    e = Finder()
    path = list(e.find(func_addr, target_addr))
    if len(path) > 0:
        print(hex(func_addr) + "[source] has call to " + hex(target_addr) + "is True")
        return path
    print(hex(func_addr) + "[source] has call to " + hex(target_addr) + "is False")
    return []
    
def find_callsite(path_list, sources):
    call_site = []
    for item in path_list:
        if(len(item) < 2):
            continue
        # 如果call list中存在source，则不考虑
        if(len(list(set(item).intersection(set(sources)))) > 0):
            continue
        
        # 取出倒数第一第二个元素
        last_call_func = item[-2]
        call_target = item[-1]
        
        # 寻找在last_call_func中，对于call_target的调用
        for xref in idautils.CodeRefsTo(call_target, False):
            func = ida_funcs.get_func(xref)
            if func is None:
                continue
            if func.start_ea == last_call_func:
                call_site.append(xref)
                
    return list(set(call_site))


def find_self_call(haystack, needle):
    # 在haystack中寻找对于needle的调用, 输出callsite
    callsite = []
    for xref in idautils.CodeRefsTo(needle, False):
        func = ida_funcs.get_func(xref)
        if func is None:
            continue
        if func.start_ea == haystack:
            callsite.append(xref)
            
    return list(set(callsite))



def gen_white_self_target(call_site_self, call_list):
    call_list_addon = []
    call_list_dup = copy.deepcopy(call_list)
    for item in call_list_dup:
        for xref in idautils.CodeRefsTo(item[1], False):
            func = ida_funcs.get_func(xref)
            if func is None:
                continue
            if func.start_ea == item[0]:
                call_list_addon.append(xref)
                
    call_list_addon.extend(call_site_self)
    return call_list_addon





import copy
def create_sink_info(func_ea, sink_all_ori, sources):
    func_ea = int(func_ea, 16)
    
    sink_all = copy.deepcopy(sink_all_ori)
    
    sink_info = []
    white_self_target = []
    for sink in sink_all:
        call_list = []
        if sink["type"] == "by_func_name":
            call_list = find_call_func_nodecomp(func_ea, idc.get_name_ea_simple(sink["name"]))
            if len(call_list) > 0:
                call_site_self = find_self_call(func_ea, idc.get_name_ea_simple(sink["name"])) # 直接调用：在当前函数中的调用位置
                call_site = list(set(call_site_self))
            
                
                for item in call_site:
                    sink_dup = copy.deepcopy(sink)
                    sink_dup["type"] = "by_call_addr"
                    sink_dup["addr"] = item
                    sink_dup["name"] = sink["name"]
                    sink_info.append(sink_dup)
                
                
                
        
        elif sink["type"] == "by_func_addr":
            call_list = find_call_func_nodecomp(func_ea, sink["addr"])
            if len(call_list) > 0:
                call_site_self= find_self_call(func_ea, sink["addr"])
                call_site = list(set(call_site_self))
                for item in call_site:
                    sink_dup = copy.deepcopy(sink)
                    sink_dup["type"] = "by_call_addr"
                    sink_dup["addr"] = item
                    sink_dup["name"] = sink["name"]
                    sink_info.append(sink_dup)
            
    return sink_info, white_self_target



def create_sink_info_ghidra(func_ea, sink_all_ori, sources):
    func_ea = int(func_ea, 16)
    
    sink_all = copy.deepcopy(sink_all_ori)
    
    sink_info = []
    white_self_target = []
    for sink in sink_all:
        call_list = []
        if sink["type"] == "by_func_name":
            sink_dup = copy.deepcopy(sink)
            sink_dup["type"] = "by_func_addr"
            sink_dup["addr"] = idc.get_name_ea_simple(sink["name"])
            if sink_dup["addr"] == 0xFFFFFFFF:
                continue
            sink_info.append(sink_dup)
                
                
        
        elif sink["type"] == "by_func_addr":
            sink_dup = copy.deepcopy(sink)
            sink_info.append(sink_dup)
            
    return sink_info, white_self_target




def get_taint_positions(source_addr, bin_info):
    for item in bin_info["sources_param"]:
        info_source_addr = item["addr"]
        if source_addr == info_source_addr:
            return item["param_info"]
    
    return [-1]
        

def ida_decompile_analysis(handlers, bin_info, sources):
    ori_sink_info = gen_sink_info(bin_info)
    print("sources at transfrom_to_taint")
    print(sources)
    
    all_calculated_func = {}
    
    for handler in handlers:
        
        source_info_to_ida_analysis = []
        for arg in handler["possible_args"]:
            arg_obj = {}
            func_name = idc.get_name(arg["source_func"])
            arg_obj[func_name] = arg["call_addr"]
            arg_obj["keyword"] = arg["key"]
            source_info_to_ida_analysis.append(arg_obj)
        
        
        for func in handler["func_addr"]:
            print("ida data analyze: " + func)
            if func in all_calculated_func.keys():
                ida_result = all_calculated_func[func]
                for ida_dataflow_result_item in ida_result:
                    if(ida_dataflow_result_item.get("possible_value", None) is not None):
                        target_keyword = ida_dataflow_result_item["keyword"]
                        for arg_internal in handler["possible_args"]:
                            if arg_internal["key"] == target_keyword:
                                if arg_internal.get("value", None) is None:
                                    arg_internal["value"] = []
                                arg_internal["value"].extend(ida_dataflow_result_item["possible_value"])
                                arg_internal["value"] = list(set(arg_internal["value"]))
                    if(ida_dataflow_result_item.get("possible_type", None) is not None):
                        target_keyword = ida_dataflow_result_item["keyword"]
                        for arg_internal in handler["possible_args"]:
                            if arg_internal["key"] == target_keyword:
                                arg_internal["type"] = ida_dataflow_result_item["possible_type"]
                continue
            all_calculated_func[func] = []
            
            new_handler = {}
            new_handler["base_addr"] = bin_info["basic"]["base"]
            new_handler["entry_addr"] = int(func, 16)
            
            sink_info, white_target = create_sink_info(func, ori_sink_info, sources)
            sink_info_to_ida_analysis = []
            for content in sink_info:
                sink_obj = {}
                sink_obj[content["name"]] = content["addr"]
                sink_info_to_ida_analysis.append(sink_obj)
            ida_dataflow_result = ida_decompiled_dataflow(int(func, 16), source_info_to_ida_analysis, sink_info_to_ida_analysis) 
            print(ida_dataflow_result)
            # 比对 
            for ida_dataflow_result_item in ida_dataflow_result:
                if(ida_dataflow_result_item.get("possible_value", None)) is not None:
                    target_keyword = ida_dataflow_result_item["keyword"]
                    for arg_internal in handler["possible_args"]:
                        if arg_internal["key"] == target_keyword:
                            print("[ida reach analysis] add " + str(ida_dataflow_result_item["possible_value"]) + "to target")
                            if arg_internal.get("value", None) is None:
                                arg_internal["value"] = []
                            arg_internal["value"].extend(ida_dataflow_result_item["possible_value"])
                            arg_internal["value"] = list(set(arg_internal["value"]))
                if(ida_dataflow_result_item.get("possible_type", None) is not None):
                    target_keyword = ida_dataflow_result_item["keyword"]
                    for arg_internal in handler["possible_args"]:
                        if arg_internal["key"] == target_keyword:
                            print("[ida reach analysis] add " + str(ida_dataflow_result_item["possible_type"]) + "to target")
                            arg_internal["type"] = ida_dataflow_result_item["possible_type"]
                    
                        
            all_calculated_func[func] = ida_dataflow_result
            
    return handlers
            
                        
                      
        
                

                
            



def transfrom_to_taint(handlers, bin_info, sources, target_dir, bin_path):

    ori_sink_info = gen_sink_info(bin_info)
    print("sources at transfrom_to_taint")
    print(sources)
    
    
    all_calculated_func = []
    
    for handler in handlers:
        
        for func in handler["func_addr"]:
            
            if func in all_calculated_func:
                continue
            all_calculated_func.append(func)
            
            new_handler = {}
            new_handler["binary_path"] = bin_path
            new_handler["base_addr"] = bin_info["basic"]["base"]
            new_handler["entry_addr"] = int(func, 16)
            
            sink_info, white_target = create_sink_info(func, ori_sink_info, sources)
            # sink_info, white_target = create_sink_info_ghidra(func, ori_sink_info, sources)
            new_handler["sink_info"] = sink_info
            
            if sink_info == []:
                continue
            
            new_handler["sources_info"] = []
            
            
            
            call_site, decomp_flag = has_call_to_internal(func, sources)
            if call_site == [] or call_site == None:
                continue
            
            added_source = []
            
            for item in call_site:
                if item[0] in added_source:
                    continue
                sources_dict = {}
                sources_dict["type"] = "by_call_addr"
                sources_dict["addr"] = item[0]
                added_source.append(item[0])
                sources_dict["taint_positions"] = get_taint_positions(item[1], bin_info)
                new_handler["sources_info"].append(sources_dict)
            
            

            if(bin_info["basic"]["arch"] == "ARM"):
                new_handler["conc_regs"] = {}
            else:
                new_handler["conc_regs"] = {}
                if 'gp' in bin_info["basic"].keys():
                    new_handler["conc_regs"]["gp"] = bin_info["basic"]["gp"]
                new_handler["conc_regs"]["t9"] = int(func, 16)
                

            ida_dataflow_analysis_wrap(int(func, 16), new_handler)
            
            
            
            file = os.path.join(target_dir, func+".json")
            save_dict_to_file(new_handler, file)
        
        
        
            
            
            
        
    