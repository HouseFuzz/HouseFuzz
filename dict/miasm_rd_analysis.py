import os
from future.utils import viewitems, viewvalues
import idaapi
import idc
import ida_hexrays


from miasm.analysis.binary import Container
from miasm.analysis.machine import Machine
from miasm.expression.expression import get_expr_mem
from miasm.analysis.data_analysis import inter_block_flow #, intra_block_flow_raw
from miasm.core.graph import DiGraph
from miasm.ir.symbexec import SymbolicExecutionEngine
from miasm.analysis.data_flow import DeadRemoval, ReachingDefinitions, DiGraphDefUse, is_stack_access
from miasm.expression.expression import ExprLoc, ExprMem, ExprId
from miasm.core.locationdb import LocationDB
from miasm.core.bin_stream_ida import bin_stream_ida


import networkx as nx


def guess_machine(addr=None):
    "Return an instance of Machine corresponding to the IDA guessed processor"

    processor_name = idc.get_inf_attr(idc.INF_PROCNAME)
    info = idaapi.get_inf_structure()

    if info.is_64bit():
        size = 64
    elif info.is_32bit():
        size = 32
    else:
        size = None

    if processor_name == "metapc":
        size2machine = {
            64: "x86_64",
            32: "x86_32",
            None: "x86_16",
        }

        machine = Machine(size2machine[size])

    elif processor_name == "ARM":
        # TODO ARM/thumb
        # hack for thumb: set armt = True in globals :/
        # set bigendiant = True is bigendian
        # Thumb, size, endian
        info2machine = {(True, 32, True): "armtb",
                        (True, 32, False): "armtl",
                        (False, 32, True): "armb",
                        (False, 32, False): "arml",
                        (False, 64, True): "aarch64b",
                        (False, 64, False): "aarch64l",
                        }

        # Get T reg to detect arm/thumb function
        # Default is arm
        is_armt = False
        if addr is not None:
            t_reg = idc.get_sreg(addr, "T")
            is_armt = t_reg == 1

        is_bigendian = info.is_be()
        infos = (is_armt, size, is_bigendian)
        if not infos in info2machine:
            raise NotImplementedError('not fully functional')
        machine = Machine(info2machine[infos])

        from miasm.analysis.disasm_cb import guess_funcs, guess_multi_cb
        from miasm.analysis.disasm_cb import arm_guess_subcall, arm_guess_jump_table
        guess_funcs.append(arm_guess_subcall)
        guess_funcs.append(arm_guess_jump_table)

    elif processor_name == "msp430":
        machine = Machine("msp430")
    elif processor_name == "mipsl":
        machine = Machine("mips32l")
    elif processor_name == "mipsb":
        machine = Machine("mips32b")
    elif processor_name == "PPC":
        machine = Machine("ppc32b")
    else:
        print(repr(processor_name))
        raise NotImplementedError('not fully functional')

    return machine




def intra_block_flow_symb(lifter, _, flow_graph, irblock, in_nodes, out_nodes):
    symbols_init = lifter.arch.regs.regs_init.copy()
    sb = SymbolicExecutionEngine(lifter, symbols_init)
    sb.eval_updt_irblock(irblock)
    print('*' * 40)
    print(irblock)


    out = sb.modified(mems=False)
    current_nodes = {}
    # Gen mem arg to mem node links
    for dst, src in out:
        src = sb.eval_expr(dst)
        for n in [dst, src]:

            all_mems = set()
            all_mems.update(get_expr_mem(n))

        for n in all_mems:
            node_n_w = (irblock.loc_key, 0, n)
            if not n == src:
                continue
            o_r = n.ptr.get_r(mem_read=False, cst_read=True)
            for i, n_r in enumerate(o_r):
                if n_r in current_nodes:
                    node_n_r = current_nodes[n_r]
                else:
                    node_n_r = (irblock.loc_key, i, n_r)
                if not n_r in in_nodes:
                    in_nodes[n_r] = node_n_r
                flow_graph.add_uniq_edge(node_n_r, node_n_w)

    # Gen data flow links
    for dst in out:
        src = sb.eval_expr(dst)
        nodes_r = src.get_r(mem_read=False, cst_read=True)
        nodes_w = set([dst])
        for n_r in nodes_r:
            if n_r in current_nodes:
                node_n_r = current_nodes[n_r]
            else:
                node_n_r = (irblock.loc_key, 0, n_r)
            if not n_r in in_nodes:
                in_nodes[n_r] = node_n_r

            flow_graph.add_node(node_n_r)
            for n_w in nodes_w:
                node_n_w = (irblock.loc_key, 1, n_w)
                out_nodes[n_w] = node_n_w

                flow_graph.add_node(node_n_w)
                flow_graph.add_uniq_edge(node_n_r, node_n_w)



def intra_block_flow_raw(lifter, ircfg, flow_graph, irb, in_nodes, out_nodes):
    """
    Create data flow for an irbloc using raw IR expressions
    """
    current_nodes = {}
    for i, assignblk in enumerate(irb):
        dict_rw = assignblk.get_rw(cst_read=True)
        current_nodes.update(out_nodes)

        # gen mem arg to mem node links
        all_mems = set()
        for node_w, nodes_r in viewitems(dict_rw):
            for n in nodes_r.union([node_w]):
                all_mems.update(get_expr_mem(n))
            if not all_mems:
                continue

            for n in all_mems:
                node_n_w = (hex(assignblk.instr.offset), i, n)
                if not n in nodes_r:
                    continue
                o_r = n.ptr.get_r(mem_read=False, cst_read=True)
                for n_r in o_r:
                    if n_r in current_nodes:
                        node_n_r = current_nodes[n_r]
                    else:
                        node_n_r = (hex(assignblk.instr.offset), i, n_r)
                        current_nodes[n_r] = node_n_r
                        in_nodes[n_r] = node_n_r
                    flow_graph.add_uniq_edge(node_n_r, node_n_w)

        # gen data flow links
        for node_w, nodes_r in viewitems(dict_rw):
            for n_r in nodes_r:
                if n_r in current_nodes:
                    node_n_r = current_nodes[n_r]
                else:
                    node_n_r = (hex(assignblk.instr.offset), i, n_r)
                    current_nodes[n_r] = node_n_r
                    in_nodes[n_r] = node_n_r

                flow_graph.add_node(node_n_r)

                node_n_w = (hex(assignblk.instr.offset), i + 1, node_w)
                out_nodes[node_w] = node_n_w

                flow_graph.add_node(node_n_w)
                flow_graph.add_uniq_edge(node_n_r, node_n_w)



def node2str(node):
    out = "%s,%s\\l\\\n%s" % node
    return out


def gen_function_data_flow_graph(lifter, ircfg, ad, block_flow_cb) -> DiGraph:
    '''
        generate data flow graph for a given function
    '''
    irblock_0 = None
    for irblock in viewvalues(ircfg.blocks):
        loc_key = irblock.loc_key
        offset = ircfg.loc_db.get_location_offset(loc_key)
        # print('{} -> {}'.format(hex(offset), irblock.loc_key))
        if offset == ad:
            irblock_0 = irblock
            break
    assert irblock_0 is not None
    flow_graph = DiGraph()
    flow_graph.node2str = node2str


    irb_in_nodes = {}
    irb_out_nodes = {}
    for label in ircfg.blocks:
        irb_in_nodes[label] = {}
        irb_out_nodes[label] = {}

    for label, irblock in viewitems(ircfg.blocks):
        block_flow_cb(lifter, ircfg, flow_graph, irblock, irb_in_nodes[label], irb_out_nodes[label])

    # for label in ircfg.blocks:
    #     print(label)
    #     print('IN', [str(x) for x in irb_in_nodes[label]])
    #     print('OUT', [str(x) for x in irb_out_nodes[label]])

    # print('*' * 20, 'interblock', '*' * 20)
    inter_block_flow(lifter, ircfg, flow_graph, irblock_0.loc_key, irb_in_nodes, irb_out_nodes)

    return flow_graph


def find_node_by_label(G, label, index, taint_info=0):
    # 根据label找到node
    ret_node = []
    for item in G.nodes():
        if label in str(item.label) and str(item.index) == str(index):
            if taint_info == 0:
                ret_node.append(item)
            elif item.var == taint_info:
                ret_node.append(item)
            
    return ret_node


def can_reach_vertex(G, vertex_a, vertex_b):
    """
    判断顶点 A 是否能够到达顶点 B 的函数。

    参数:
    G (networkx.DiGraph): 输入的有向图
    vertex_a (node): 需要检查的起始顶点
    vertex_b (node): 需要检查是否可达的目标顶点

    返回:
    bool: 如果顶点 A 能够到达顶点 B,返回 True,否则返回 False
    """
    try:
        # 使用 nx.has_path 函数检查是否存在从 vertex_a 到 vertex_b 的路径
        return nx.has_path(G, vertex_a, vertex_b)
    except nx.NetworkXNoPath:
        # 如果不存在路径,返回 False
        return False
    

def ida_dataflow_analysis_wrap(func_addr, handler):
    # 调用ida_dataflow_analysis，并分析其产生的结果
    all_sources_callsite = []
    all_sinks_callsite = []
    for item in handler['sink_info']:
        all_sinks_callsite.append(item["addr"])
    for item in handler["sources_info"]:
        source_obj = {}
        source_obj["addr"] = item["addr"]
        if(len(item["taint_positions"]) == 1):
            source_obj["taint"] = ExprId("R0", 32)
        else:
            source_obj["taint"] = ExprId("SP", 32)
        all_sources_callsite.append(source_obj)
    
    # 调用数据流分析函数
    rdd_result = ida_dataflow_analysis(func_addr, all_sources_callsite, all_sinks_callsite)
    print("rdd result for " + hex(func_addr))
    print(rdd_result)




def ida_dataflow_analysis(function_addr:int, source, sink) -> None:
    
    loc_db = LocationDB()

    ###################### IDA specific #######################
    machine = guess_machine() 
    bin_stream = bin_stream_ida()
    
    # Populate symbols with ida names
    import idautils
    all_names = []
    for ad, name in idautils.Names():
        if name is None:
            continue
        if name in all_names:
            continue
        all_names.append(name)
        loc_db.add_location(name, ad)


    ###################### Reverse-tool-independent ######################
    
    mdis = machine.dis_engine(bin_stream, loc_db=loc_db, dont_dis_nulstart_bloc=True)
    mdis.follow_call = True
    lifter = machine.lifter_model_call(loc_db=loc_db)

    print('disassembling function: {}'.format(hex(function_addr)))
    asmcfg = mdis.dis_multiblock(function_addr)

    print('generating IR...')
    ircfg = lifter.new_ircfg_from_asmcfg(asmcfg)
    deadrm = DeadRemoval(lifter)
    # deadrm(ircfg) # TODO: 这里会删掉一部分IR，需要研究一下


    reaching_defs = ReachingDefinitions(ircfg)
    defuse = DiGraphDefUse(reaching_defs)
    
    node_cnt = 0
    for item in defuse.nodes():
        node_cnt += 1
    print(f"{hex(function_addr)} has node cnt {node_cnt}")
    
    
    addr2node = {}
    for block in viewvalues(reaching_defs.ircfg.blocks):
        for index, assignblk in enumerate(block):
            addr_obj = {}
            # print("loc_key is " + loc_key)
            addr_obj["label"] = str(block.loc_key)
            addr_obj["index"] = index
            if addr2node.get(hex(assignblk.instr.offset), None) is None: 
                addr2node[hex(assignblk.instr.offset)] = []
                addr2node[hex(assignblk.instr.offset)].append(addr_obj)
            else:
                addr2node[hex(assignblk.instr.offset)].append(addr_obj)
                
    sink_nodes = []
    sink_node_cnt = 0
    for item in sink:
        
        tmp_sink_nodes = addr2node.get(hex(item), None)
        if tmp_sink_nodes is None:
            print(f"strange, sink {hex(item)} is not in addr2node")
            continue
        tmp_object = {}
        tmp_object["node"] = []
        tmp_object["addr"] = item
        for sink_item in tmp_sink_nodes:
            tmp_node = find_node_by_label(defuse, sink_item["label"], sink_item["index"])
            tmp_object["node"].append(tmp_node)
            sink_node_cnt += 1
            
        sink_nodes.append(tmp_object)
    
    
    
    source_nodes = []
    source_node_cnt = 0
    for item in source:
        # print("check " + hex(item["addr"]))
        tmp_source_nodes = addr2node.get(hex(item["addr"]), None)
        if tmp_source_nodes is None:
            addr_hex=hex(item["addr"])
            print(f"strange, source {addr_hex} is not in addr2code")
            continue
        tmp_object = {}
        tmp_object["node"] = []
        tmp_object["addr"] = item["addr"]
        for source_item in tmp_source_nodes:
            tmp_node = find_node_by_label(defuse, source_item["label"], source_item["index"], item["taint"])
            tmp_object["node"].append(tmp_node)
            source_node_cnt += 1
        source_nodes.append(tmp_object)
        
    rd_result = []
    print(source_nodes)
    print(sink_nodes)
    print(f"source cnt: {source_node_cnt}, sink_cnt: {sink_node_cnt}")
    if(source_node_cnt * sink_node_cnt > 300 or (sink_node_cnt//source_node_cnt) > 3 ):
        return []
    
    
    
    

    
    for source_item in source_nodes:
        for sink_item in sink_nodes:
            for source_node_in in source_item["node"]:
                for sink_node_in in sink_item["node"]:
                    
                    for inside_source_node_in in source_node_in:
                        for inside_sink_node_in in sink_node_in:
                            # print(inside_source_node_in.var)
                            # print("inside_source_node_in.var == ExprId('SP', 32) is " + str(inside_source_node_in.var == ExprId('SP', 32)))
                            if inside_source_node_in.var == ExprId('IRDst', 32):
                                continue
                            result = defuse.find_path(inside_source_node_in, inside_sink_node_in)
                            if(result != [] and len(result)==1):
                                print("traverse result")
                                print(result)
                                rd_list = []
                                rd_list.append(source_item["addr"])
                                rd_list.append(sink_item["addr"])
                                rd_result.append(rd_list)
                    #print(source)
                    #print(sink)
                    
            
    list2 = list(set([tuple(t) for t in rd_result]))
    
    return list2



import re
import copy
def ida_decompiled_dataflow(func_addr:int, source_funcs_ori:list, sink_funcs:list):

    source_funcs = copy.deepcopy(source_funcs_ori)
    try:
        cfunc = ida_hexrays.decompile(func_addr)
    except Exception as e:
        print("[ida_decompiled_dataflow] not able to decompile, reason: " + str(e))
        return []
    
    if not cfunc:
        print("[ida_decompiled_dataflow] no decompile function")
        return []
    
    
    argument_regex = "[a-zA-Z_][a-zA-Z0-9_]*,"
    retval_regex = "([a-zA-Z0-9-_]+ =)"
    
    func_str = str(cfunc)
    func_lines = [line for line in func_str.split("\n")]
    for item in source_funcs:
        found_source = 0
        argument = []
        for line in func_lines:
            if found_source == 0:
                if item['keyword'] in line:
                    argument = re.findall(argument_regex, line)
                    for argname in argument:
                        argname = argname.replace(",","")
                    to_delete = []
                    for argname in argument:
                        if 'dword' in argname:
                            to_delete.append(argname)
                    for delete_item in to_delete:
                        argument.remove(delete_item)
                    retval = re.findall(retval_regex, line)
                    retval2 = []
                    for retname in retval:
                        retname = retname.replace("=", "")
                        retname = retname.replace(" ", "")
                        retval2.append(retname)
                    
                    argument.extend(retval2)
                    
                    found_source = 1
                    item["argument_var"] = argument
            elif found_source == 1:
                for arg in argument:
                    if arg in line:
                        for sink_item in sink_funcs:
                            name = list(sink_item.keys())[0]
                            if name in line:
                                if name in ["strcmp", "strncmp", "strcasecmp","strncasecmp","strstr","strsep","strcspn","strpbrk","strchr","strrchr"]:
                                    str_pattern = r'"([^"]*)"'
                                    has_str = re.findall(str_pattern, line)
                                    if has_str is not None:
                                        if item.get("possible_value", None) is None:
                                            item["possible_value"] = []
                                            item["possible_value"].extend(list(set(has_str)))
                                        else:
                                            item["possible_value"].extend(list(set(has_str)))
                                elif name in ["atoi", "strtod", "strtol", "strtoul"]:
                                    if item.get("possible_type", None) is None:
                                        item["possible_type"] = "int"
    print("[ida_decompiled_dataflow] result for " + hex(func_addr))
    print(source_funcs)
    return source_funcs
                            
                
                    
                
                
    
    pass


def miasm_dataflow_analysis(function_addr:int, function_name:str, output_dir:str, filepath:str, arch:str = "X86_64", defuse_only: bool = False) -> None:

    bin_stream = Container.from_stream(open(filepath, 'rb'), loc_db).bin_stream
    machine = Machine(arch)

    loc_db = LocationDB()
    mdis = machine.dis_engine(bin_stream, loc_db=loc_db, dont_dis_nulstart_bloc=True)
    mdis.follow_call = True
    lifter = machine.lifter_model_call(loc_db=loc_db)

    print('disassembling function: {}:{}'.format(hex(function_addr), function_name))
    asmcfg = mdis.dis_multiblock(function_addr)

    print('generating IR...')
    ircfg = lifter.new_ircfg_from_asmcfg(asmcfg)
    deadrm = DeadRemoval(lifter)

    with open(os.path.join(output_dir, '{}.asm2ir'.format(function_name)),'w') as f:
        f.write('\tOFFSET\t|  ASM\t|  SRC ->  DST\n')
        for lbl, irblock in ircfg.blocks.items():
            insr = []
            for assignblk in irblock:
                for dst, src in assignblk.iteritems():
                    f.write('\t{}\t|  {}\t| {} -> {}\n'.format(hex(assignblk.instr.offset), assignblk.instr, src, dst))

    if not defuse_only:
        block_flow_cb = intra_block_flow_raw # if args.symb else intra_block_flow_symb

        dfg = gen_function_data_flow_graph(lifter, ircfg, function_addr, block_flow_cb)
        open(os.path.join(output_dir,'{}_dfg.dot'.format(function_name)), 'w').write(dfg.dot())

    reaching_defs = ReachingDefinitions(ircfg)
    defuse = DiGraphDefUse(reaching_defs)
    open(os.path.join(output_dir,'{}_defuse.dot'.format(function_name)), 'w').write(defuse.dot())

    '''
    根据block_loc_key + assignblk_idx 可以推算出instr offset，所以这个def-use图也是可以对应回指令的
    '''
    LocKeyIdx2InstrOffset = {}
    for block in viewvalues(reaching_defs.ircfg.blocks):
        for index, assignblk in enumerate(block):
            LocKeyIdx2InstrOffset['{}_{}'.format(block.loc_key, index)] = hex(assignblk.instr.offset)

    # print(['{}:{}'.format(key,LocKeyIdx2InstrOffset[key]) for key in LocKeyIdx2InstrOffset])
    open(os.path.join(output_dir,'{}_LocKeyIdx2InstrOffset.map'.format(function_name)), 'w').write(
        '\n'.join(['{}:{}'.format(key,LocKeyIdx2InstrOffset[key]) for key in LocKeyIdx2InstrOffset]))
        


