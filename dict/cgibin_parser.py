import ida_hexrays
import json
import re
import idautils
import ida_idaapi
import idaapi
import ida_funcs
import idc
import ida_idp
import ida_bytes
import os

def get_main_addr():
    # 获取main函数地址并返回
    main_addr = 0
    main = idc.get_name_ea_simple("main")
    if main != None and main != 0xffffffff:
        main_addr = main
        return main_addr
    # 没有Main的符号
    entry_point = idaapi.get_inf_structure().start_ea
    main_addr = 0

    def follow_call(ea):
        cmd = idc.GetDisasm(ea)
        if "B" in cmd:
            operand = cmd.split(' ')[-1]
            if operand.startswith('_'):
                return idc.get_name_ea_simple(operand)
            else:
                return idc.get_operand_value(ea, 0)
        return None
    

    for ea in idautils.FuncItems(entry_point):

        target = follow_call(ea)
        if target is None:
            continue
    
        target_name = idc.get_func_name(target)
        # print(target_name)
        if target_name.startswith('__uClibc_main') or target_name.startswith('__libc_start_main'):
            while True:
                disasm = idc.GetDisasm(ea)
                if "sub_" not in disasm:
                    ea = idc.prev_head(ea)
                    continue
                else:
                    break
            main_ptr = idc.get_operand_value(ea, 1)
            if(main_ptr != None):
                main_content = ida_bytes.get_dword(main_ptr)
            if(ida_funcs.get_func(ea) != None):
                main_addr = main_content
            else:
                main_addr = main_ptr
            return main_addr

class my_super_visitor(ida_hexrays.ctree_visitor_t):
    def __init__(self):
        ida_hexrays.ctree_visitor_t.__init__(self, ida_hexrays.CV_FAST) # CV_FAST does not keep parents nodes in CTREE
    
    name_handleraddr = [] # 返回的内容
    
    def find_ptr_in_expr(self, expr):
        if(expr.op == ida_hexrays.cot_obj):
            # print("cot_obj e.ea ", hex(expr.ea), "obj_ea ", hex(expr.obj_ea))
            return hex(expr.obj_ea)
        elif(expr.op == ida_hexrays.cot_asg):
            # print("cot_asg e.ea ", hex(expr.ea), "obj_ea ", hex(expr.obj_ea))
            return hex(expr.obj_ea)
        # TODO: 还有一个是cast类型的
        elif(expr.op == ida_hexrays.cot_cast):
            # print(dir(expr))
            # print("2, expr.x.op", expr.x.op) # 强制转换类型，可能第二位是 cot_ref      = 52,  ///< &x
            if(expr.x.op == ida_hexrays.cot_ref):
                # print("cot_cast e.ea ", hex(expr.ea), "x.obj_ea ", hex(expr.x.x.obj_ea))
                return hex(expr.x.x.obj_ea)
            if(expr.x.op == ida_hexrays.cot_obj):
                # print("cot_obj e.ea ", hex(expr.ea), "expr.x.obj_ea ", hex(expr.x.obj_ea))
                return hex(expr.x.obj_ea)

        
        
            
    
    def find_ptr_in_block(self, block, str_content):
        addr_case = []
        for stmt in block:
            print("stmt.op", stmt.op)
            
            if(stmt.op == ida_hexrays.cit_expr):
                # print(dir(stmt.cexpr))
                if hasattr(stmt.cexpr, 'x'):
                    if(stmt.cexpr.x is not None):
                        func_addr = self.find_ptr_in_expr(stmt.cexpr.x)
                        if(func_addr != None and func_addr != '0xffffffff'):
                            addr_case.append(func_addr)
                if hasattr(stmt.cexpr, 'y'):
                    if(stmt.cexpr.y is not None):
                        func_addr = self.find_ptr_in_expr(stmt.cexpr.y)
                        if(func_addr != None and func_addr != '0xffffffff'):
                            addr_case.append(func_addr)
                        
            # DIR868LB1
            if(stmt.op == ida_hexrays.cit_return):
                # print(dir(stmt))
                retinfo = stmt.creturn
                if(hasattr(retinfo.expr, 'op')):
                    if(retinfo.expr.op == ida_hexrays.cot_call):
                        called_addr = retinfo.expr.x.obj_ea
                        if(called_addr != None and called_addr != '0xffffffff'):
                            addr_case.append(hex(called_addr))

                
                    
        return_dict = {}
        return_dict["name"] = str_content
        return_dict["possible_addr"] = addr_case
        return return_dict
            
    
    
    def visit_insn(self, i):
        if i.op == ida_hexrays.cit_if:
            # print("found if")
            if_cond= i.cif.expr
            then_body = i.cif.ithen
            else_body = i.cif.ielse
            judgement = None # judgement代表当前strcmp是取反还是不是，同时如果不是None说明后面可以分析内部表达式. judgement=0代表当前strcmp取反了，应该判断then语句，否则应该判断else语句
            if(if_cond.op == ida_hexrays.cot_lnot):
                if_expr = if_cond.x
                # print(if_expr.op)
                if(if_expr.op == ida_hexrays.cot_call):
                    called_func_expr = if_expr.x
                    if called_func_expr.op == ida_hexrays.cot_obj:
                        addr = called_func_expr.obj_ea
                        func_name = idaapi.get_name(addr)
                        if(func_name == "strcmp"):
                            judgement = 0
                            # print("yay, strcmp with lnot")
                            for arg in if_expr.a:
                                if arg.op == ida_hexrays.cot_obj:
                                    str_addr = arg.obj_ea
                                    str_content = idc.get_strlit_contents(str_addr)
                                    print("fp name: ", str_content) # strcmp 内部的常量字符串名称
            # 判断完if的内部expr可以判断对应的函数指针
            if(judgement == 0 and then_body):
                if(then_body.op == ida_hexrays.cit_block):
                    block = then_body.cblock
                    self.name_handleraddr.append(self.find_ptr_in_block(block, str_content))
                    
                
                    
            if if_cond.op == ida_hexrays.cot_call:
                print("found call in cond")
            return 0
        

        return 0
    def visit_expr(self, e):
        return 0
                                 
                                                                                                                      
              
def pretty_print_json(dict_obj):
    pretty_json = json.dumps(dict_obj, indent=4, ensure_ascii=False)
    print(pretty_json)                     
                          
                                
                                      
def save_dict_to_file(your_dict, filename):
    with open(filename, 'w') as f:
        json.dump(your_dict, f, indent=4)                                            

class FuncCallCollector(ida_hexrays.ctree_visitor_t):
    def __init__(self):
        ida_hexrays.ctree_visitor_t.__init__(self, ida_hexrays.CV_FAST)
        self.call_exprs = []

    def visit_expr(self, e):
        if e.op == ida_hexrays.cot_call:
            self.call_exprs.append(e)
        elif e.op == ida_hexrays.cot_obj and isinstance(e.x, ida_hexrays.cexpr_t) and e.x.op == ida_hexrays.cot_cast:
            insn = idaapi.decode_insn(e.ea)
            if insn and idaapi.is_call_insn(insn):
                self.call_exprs.append(e)

        return 0  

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
            if func_name in ['strcmp', 'strncmp', 'strstr', 'strcasecmp', 'strncasecmp']:
                for arg in call_expr.a:
                    if arg.op == ida_hexrays.cot_obj:
                        str_addr = arg.obj_ea
                        str_content = idc.get_strlit_contents(str_addr)
                        if(str_content != None):
                            if(b" " not in str_content):
                                res.append(str_content.decode())
            if func_name in ['strchr', 'strrchr']:
                for arg in call_expr.a:
                    # 获取其中的常量char类型参数，并转换为单个字符的字符串
                    if arg.op == ida_hexrays.cot_num:
                        char_code = arg.n._value
                        if 0 <= char_code <= 255:
                            char = chr(char_code)
                            res.append(char)
            else:
                res.extend(find_str_values(addr, max_depth, current_depth + 1))

    return list(set(res))


def has_non_alphabet(input_str):
    # 使用ascii的上下限来判断是不是字母
    for char in input_str:
        if not (('a' <= char <= 'z') or ('A' <= char <= 'Z')):
            return True  # 发现非英文字母，返回True
    return False  # 没找到非英文字母，返回False

def formulate_args(args):
    keys = []
    values = []
    for con in args:
        if('?' in con or '=' in con):
            con = con.replace("?","")
            con = con.replace("=", "")
            if(con != ""):
                keys.append(con)
            continue
        elif(has_non_alphabet(con)):
            values.append(con)
            continue
        keys.append(con)
        values.append(con)
        
    return keys, values
 
 
 
def save_dict_to_file(your_dict, filename):
    with open(filename, 'w') as f:
        json.dump(your_dict, f, indent=4)
 
 
 
def main(store_folder, name):
    if(store_folder == None):
        print("Please provide first argument as store folder")
    main_addr = get_main_addr()
    print("main_addr" + hex(main_addr))
    if(main_addr == None):
        print("Cannot find main addr")
        return 
    cfunc = idaapi.decompile(main_addr)
    v = my_super_visitor()
    v.apply_to(cfunc.body, None)
    print(v.name_handleraddr)
    
    for item in v.name_handleraddr:
        item["possible_name"] = []
        item["possible_name"].append(item["name"].decode())
        del item["name"]
        root_addr = int(item["possible_addr"][0], 16)
        args = find_str_values(root_addr, 5)
        # TODO
        keys, values = formulate_args(args)
        item["possible_args"] = keys
        item["possible_values"] = values
    
    fname = os.path.join(store_folder, name)
    save_dict_to_file(v.name_handleraddr, fname)
 
            
if __name__ == "__main__":
    idc.auto_wait()      
    main(idc.ARGV[1], idc.ARGV[2]) # 需要第一个参数来获取储存位置
    idc.qexit(0)
    
