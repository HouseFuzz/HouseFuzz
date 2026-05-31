import idaapi
import idautils
import idc
from collections import Counter
import ida_hexrays
import json
import re



class FuncCallCollector(ida_hexrays.ctree_visitor_t):
    def __init__(self):
        ida_hexrays.ctree_visitor_t.__init__(self, ida_hexrays.CV_FAST)
        self.call_exprs = []

    def visit_expr(self, e):
        if e.op == ida_hexrays.cot_call:
            self.call_exprs.append(e)

        # 返回0以便于继续访问（如果返回1，访问就在这里停止）
        return 0 


def find_str_args(func_addr, source):
    
    print("start find args for " + hex(func_addr) + "sources: " + str([hex(item) for item in source]))
    def remove_duplicate_dicts(dict_list):
        result = []
        seen = set()
        
        for dict in dict_list:
            key = dict.get("key", None)
            if key is None or key in seen:
                continue
            seen.add(key)
            result.append(dict)
        
        return result

    return_key = []
    used_sources = []
    # 获取反编译信息
    func_str = ""
    try:
        f = ida_hexrays.decompile(func_addr)
        if not f:
            print("unable to decompile, not func")
            return [], []
        func_str = str(f)
    except Exception as e:
        print("unable to decompile ", str(e))
        return [], []

    # 创建并运行访问器
    v = FuncCallCollector()
    v.apply_to_exprs(f.body, None)

    line_call_dict = {}
    for call_expr in v.call_exprs:
        
        called_func_expr = call_expr.x
        if called_func_expr.op == ida_hexrays.cot_obj:
            addr = called_func_expr.obj_ea
            print("call addr: " + hex(addr))
            if addr in source:
                used_sources.append(addr)
                
                call_addr = call_expr.ea
                print("len(call_expr.a) is " + str(len(call_expr.a)))
                found_key = 0
                if(len(call_expr.a) > 0):
                    for arg in call_expr.a:
                        print("call_expr.a inside")
                        res = {}
                        print(arg.op, "call addr is " + hex(call_addr))
                        if arg.op == ida_hexrays.cot_obj:
                            str_addr = arg.obj_ea
                            str_content = idc.get_strlit_contents(str_addr)
                            # print(str_content)
                            if(str_content != None):
                                if(b" " not in str_content):
                                    res["key"] = str_content.decode()
                                    res["call_addr"] = call_addr
                                    res["source_func"] = addr
                                    found_key = 1
                                    return_key.append(res)
                                else:
                                    if(arg.x != None and arg.x.op == ida_hexrays.cot_idx and arg.x.y.op == ida_hexrays.cot_num):
                                        str_addr = arg.x.x.obj_ea + arg.x.y.numval()
                                        str_content = idc.get_strlit_contents(str_addr)
                                        # print(str_content)
                                        if(str_content != None):
                                            if(b" " not in str_content):
                                                res["key"] = str_content.decode()
                                                res["call_addr"] = call_addr
                                                res["source_func"] = addr
                                                found_key = 1
                                                return_key.append(res)
                        if arg.op == ida_hexrays.cot_cast:
                            cast_type = arg.x.type
                            if cast_type.is_ptr() and cast_type.get_pointed_object().is_char():
                                str_content = idc.get_strlit_contents(arg.x.obj_ea)
                                print(str_content)
                                if(str_content != None):
                                    if(b" " not in str_content):
                                        
                                        res["key"] = str_content.decode()
                                        res["call_addr"] = call_addr
                                        res["source_func"] = addr
                                        print("!!append")
                                        found_key = 1
                                        print(res)
                                        return_key.append(res)
                                else:
                                    if(arg.x.x != None and arg.x.x.op == ida_hexrays.cot_idx and arg.x.x.y.op == ida_hexrays.cot_num):
                                        str_addr = arg.x.x.x.obj_ea + arg.x.x.y.numval()
                                        str_content = idc.get_strlit_contents(str_addr)
                                        print(str_content)
                                        if(str_content != None):
                                            if(b" " not in str_content):
                                                res["key"] = str_content.decode()
                                                res["call_addr"] = call_addr
                                                res["source_func"] = addr
                                                found_key = 1
                                                return_key.append(res)
                                                
                        if arg.op == ida_hexrays.cot_ref:
                            if(arg.x != None and arg.x.op == ida_hexrays.cot_idx and arg.x.y.op == ida_hexrays.cot_num):
                                str_addr = arg.x.x.obj_ea + arg.x.y.numval()
                                str_content = idc.get_strlit_contents(str_addr)
                                if(str_content != None):
                                    if(b" " not in str_content):
                                        res["key"] = str_content.decode()
                                        res["call_addr"] = call_addr
                                        res["source_func"] = addr
                                        found_key = 1
                                        return_key.append(res)
                if(found_key == 0 or len(call_expr.a) == 0):
                    print("search by decompile code")
                    res = {}
                    res["call_addr"] = call_addr
                    res["source_func"] = addr
                    
                    func_name = idaapi.get_name(addr)
                    line_with_sink = []
                    for line in func_str.split("\n"):
                        if func_name in line:
                            line_with_sink.append(line)
                    
                    print(line_with_sink)
                    if(line_call_dict.get(func_name, None) is None):
                        line_call_dict[func_name] = 0
                    else:
                        line_call_dict[func_name] += 1
                    pattern_str_constant = '".*"'
                    if(line_call_dict[func_name] >= len(line_with_sink)):
                        print("?? WTF line_call_dict[func_name] > len(line_with_sink)")
                        continue
                    has_str = re.search(pattern_str_constant, line_with_sink[line_call_dict[func_name]])
                    if has_str is not None:
                        constant = has_str.group() # 一般只选择第一个匹配项
                        res["key"] = constant
                    return_key.append(res)
                    
                    

    
    print(hex(func_addr) + "has keys")
    print(remove_duplicate_dicts(return_key))
    
    return remove_duplicate_dicts(return_key), list(set(used_sources))

def find_str_values(func_addr, max_depth, current_depth=0):
    if current_depth == max_depth:
        return []

    res = []

    # 获取反编译信息
    try:
        f = ida_hexrays.decompile(func_addr)
        if not f:
            return res
    except:
        return []

    # 创建并运行访问器
    v = FuncCallCollector()
    v.apply_to_exprs(f.body, None)

    for call_expr in v.call_exprs:
        called_func_expr = call_expr.x
        if called_func_expr.op == ida_hexrays.cot_obj:
            addr = called_func_expr.obj_ea
            func_name = idaapi.get_name(addr)  # 获取函数名
            if func_name in ['strcmp', 'strncmp', 'strstr', 'strcasecmp', 'strncasecmp', 'strpbrk']:
                for arg in call_expr.a:
                    if arg.op == ida_hexrays.cot_obj:
                        str_addr = arg.obj_ea
                        str_content = idc.get_strlit_contents(str_addr)
                        if(str_content != None):
                            if(b" " not in str_content):
                                res.append(str_content.decode())
            else:
                res.extend(find_str_values(addr, max_depth, current_depth + 1))

    return list(set(res))

# 从handler地址中找到可能的参数key以及value

def find_type_by_source(used_sources, bin_info):
    types = []
    for target_addr in used_sources:
        for item in bin_info["sources_param"]:
            if target_addr == item["addr"]:
                types.append(item["type_info"])
        

    return list(set(types))


def get_str_from_block(block):
    def filter_constant_in_block(constant):
        # 过滤直接从block中提取的constant
        replace_list = ["\"", "\\"]
        ret_val = ""
        for item in  replace_list:
            ret_val = constant.replace(item, "")
        return ret_val
    
    def is_valid_constant(constant):
        wrong_list = ['!', '@', '#', '$', '<', '>', '^', '&', '(', ')', ' ', '\\', '\'', '\"', ';', ':', '\\x', '\\t', ' ', '{', '}']
        constant = constant.replace('\\', "")
        constant = constant.replace('\'', "")
        constant = constant.replace('\"', "")
        for item in wrong_list:
            if item in constant:
                return False
        
        if(len(constant) < 4):
            return False
        return True
    
    
    BLACKLIST = ["haystack"]
    # 提取block中的常量字符串
    curr_addr = block.start_ea
    str_pattern = "\".*\""
    constant_value = []
    while curr_addr < block.end_ea:
        has_str = re.search(str_pattern, idc.GetDisasm(curr_addr))
        if has_str is not None:
            constant = has_str.group()
            print(constant)
            if constant not in BLACKLIST:
                if is_valid_constant(constant):
                    constant = constant.replace("\\", "")
                    constant = constant.replace("\"", "")
                    constant = constant.replace('\'', "")
                    constant_value.append(filter_constant_in_block(constant))
                else:
                    print(constant + " not valid ")
        curr_addr = idc.next_head(curr_addr, block.end_ea)
        
    return list(set(constant_value))



def find_str_args_inblock(func_addr, source):
    print("find str_args inblock, addr=" + hex(func_addr))
    possible_keys = []
    used_sources = []
    for item in source:
        func_name = idc.get_name(item)
        # 在CFG上遍历
        f_blocks = idaapi.FlowChart(idaapi.get_func(func_addr), flags=idaapi.FC_PREDS)
        for block in f_blocks:
            tmp_possible_keys = []
            curr_addr = block.start_ea
            while curr_addr < block.end_ea:
                disasm = idc.GetDisasm(curr_addr)
                if func_name in disasm:
                    used_sources.append(item)
                    tmp_possible_keys.extend(get_str_from_block(block))
                    tmp_possible_keys = list(set(tmp_possible_keys))
                curr_addr = idc.next_head(curr_addr, block.end_ea)
            for constant in tmp_possible_keys:
                key_object = {}
                key_object["key"] = constant
                key_object["source_func"] = item
                key_object["call_addr"] = 0xffffffff
                possible_keys.append(key_object)
                
    return possible_keys, list(set(used_sources))
    



def get_args_keys(handlers, source, bin_info):
    for item in handlers:
        item["possible_args"] = []
        item["possible_values"] = []
        for addr in item["func_addr"]:
            target_addr = int(addr, 16)
            res1, used_sources = find_str_args(target_addr, source)
            if(res1 == [] and used_sources == []):
                res1, used_sources = find_str_args_inblock(target_addr, source)
            item["possible_args"] += res1
            
            item["possible_type"] = find_type_by_source(used_sources, bin_info)
            
            res2 = find_str_values(target_addr, 3) # 数字代表递归发现value的深度
            item["possible_values"] += res2

    
    return handlers        
    # pretty_print_json(handlers)
    
    
# get_args_keys()
        





















