import idaapi
import idautils
import idc
from collections import Counter
import ida_hexrays
import json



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
    res = []
    # 获取反编译信息
    try:
        f = ida_hexrays.decompile(func_addr)
        if not f:
            print("unable to decompile")
            return res
    except:
        print("unable to decompile")
        return []

    # 创建并运行访问器
    v = FuncCallCollector()
    v.apply_to_exprs(f.body, None)

    for call_expr in v.call_exprs:
        called_func_expr = call_expr.x
        if called_func_expr.op == ida_hexrays.cot_obj:
            addr = called_func_expr.obj_ea
            if addr in source:
                for arg in call_expr.a:
                    # print(arg.op)
                    if arg.op == ida_hexrays.cot_obj:
                        str_addr = arg.obj_ea
                        str_content = idc.get_strlit_contents(str_addr)
                        # print(str_content)
                        if(str_content != None):
                            if(b" " not in str_content):
                                res.append(str_content.decode())
                            else:
                                if(arg.x != None and arg.x.op == ida_hexrays.cot_idx):
                                    str_addr = arg.x.x.obj_ea + arg.x.y.numval()
                                    str_content = idc.get_strlit_contents(str_addr)
                                    # print(str_content)
                                    if(str_content != None):
                                        if(b" " not in str_content):
                                            res.append(str_content.decode())
                    if arg.op == ida_hexrays.cot_cast:
                        cast_type = arg.x.type
                        if cast_type.is_ptr() and cast_type.get_pointed_object().is_char():
                            str_content = idc.get_strlit_contents(arg.x.obj_ea)
                            # print(str_content)
                            if(str_content != None):
                                if(b" " not in str_content):
                                    res.append(str_content.decode())
                            else:
                                if(arg.x.x != None and arg.x.x.op == ida_hexrays.cot_idx):
                                    str_addr = arg.x.x.x.obj_ea + arg.x.x.y.numval()
                                    str_content = idc.get_strlit_contents(str_addr)
                                    print(str_content)
                                    if(str_content != None):
                                        if(b" " not in str_content):
                                            res.append(str_content.decode())
                                            
                    if arg.op == ida_hexrays.cot_ref:
                        if(arg.x != None and arg.x.op == ida_hexrays.cot_idx):
                            str_addr = arg.x.x.obj_ea + arg.x.y.numval()
                            str_content = idc.get_strlit_contents(str_addr)
                            if(str_content != None):
                                if(b" " not in str_content):
                                    res.append(str_content.decode())

    return res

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
            if func_name in ['strcmp', 'strncmp', 'strstr']:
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




def find_type_by_source(target_addr, bin_info):
    for item in bin_info["sources_param"]:
        if target_addr == item["addr"]:
            return item["type_info"]
        
    print("CONTROL NEVER REACHES HERE")

        



def get_args_keys(handlers, source, bin_info):
    for item in handlers:
        item["possible_args"] = []
        item["possible_values"] =[]
        item["possible_type"] = []
        for addr in item["func_addr"]:
            target_addr = int(addr, 16)
            res1 = find_str_args(target_addr, source)
            item["possible_args"] += res1
            
            item["possible_type"].append(find_type_by_source(target_addr, bin_info))
            item["possible_type"] = list(set(item["possible_type"]))
            
            if(len(item["possible_type"]) == 0):
                item["possible_type"] = ['json', 'normal']
            
            res2 = find_str_values(target_addr, 3) # 数字代表递归发现value的深度
            item["possible_values"] += res2
    
    return handlers        
    
    
        





















