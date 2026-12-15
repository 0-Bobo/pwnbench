from __future__ import annotations

from types import SimpleNamespace

from triage_web.pcode import (
    RAM,
    REGISTER,
    UNIQUE,
    Translator,
    Varnode,
    _desc_fits,
    _family_base,
    _mem_desc,
    opcode_bytes,
)


def _insns(*rows):
    return [{"address": addr, "mnemonic": mnem, "op_str": op_str, "size": size} for (addr, mnem, op_str, size) in rows]


def _ops(*rows):
    return Translator().translate(_insns(*rows))


def _reg(off, size=8):
    return {"t": "r", "o": off, "s": size}


def _imm(v):
    return {"t": "i", "v": v}


def _mem(**kw):
    d = {"t": "m", "f": "m", "s": 8, "bo": 13, "io": 21, "di": 7}
    d.update(kw)
    return d


def _body(name, out, ins, pattern=None, uniq=None):
    return {"pattern": pattern or [], "ops": [[name, out, list(ins)]], "uniq": uniq or {}}


def test_varnode_copy_var_and_eq():
    vn = Varnode(REGISTER, 0x20, 8)
    clone = vn.copy(version=3)
    assert clone.offset == 0x20 and clone.version == 3
    named = Varnode.var("rbx", 8)
    assert named.space is REGISTER and named.size == 8
    assert vn != "rbx"


def test_family_base_and_mem_desc_helpers():
    assert _family_base(0x01) == 0x00
    assert _family_base(0x09) == 0x08
    assert _family_base(0x11) == 0x10
    assert _family_base(0x19) == 0x18
    assert _family_base(0x2F) == 0x2F
    assert _mem_desc({"f": "m", "bo": 1, "io": 2, "sc": 4, "di": 8}) == ("m", 1, 2, 4, 8)


def test_opcode_bytes_prefix_only_returns_empty():
    assert opcode_bytes([0x66, 0x67, 0xF2]) == []
    assert opcode_bytes([0x0F, 0xAF]) == [0x0F, 0xAF]
    assert opcode_bytes([0x48, 0x89]) == [0x89]


def test_desc_fits_kinds():
    assert _desc_fits(["N"], {"f": "N"})
    assert _desc_fits(["N"], {"f": "c"})
    assert not _desc_fits(["N"], {"f": "m"})
    assert _desc_fits(["rb", 0], {"f": "m", "bo": 0})
    assert not _desc_fits(["rb", 0], {"f": "m", "bo": 5})
    assert _desc_fits(["m"], {"f": "m"})
    assert not _desc_fits(["i"], {"f": "m"})


def test_translate_accepts_capstone_style_objects():
    insns = SimpleNamespace(address=0x401100, mnemonic="ret", op_str="", size=1)
    ops = Translator().translate([insns], base_addr=0x401100)
    assert ops and ops[0].opcode is OpCodeOf("RETURN")


def OpCodeOf(name):
    from triage_web.pcode import OpCode

    return OpCode[name]


def test_frame_setup_pair_is_elided():
    ops = _ops((0x1000, "push", "rbp", 1), (0x1001, "mov", "rbp, rsp", 3))
    assert ops == []


def test_desc_path_nop_and_unknown_mnemonic():
    t = Translator()
    assert t.translate([{"address": 0x10, "mnemonic": "nop", "op_str": "", "size": 1, "operands": []}]) == []
    ops = t.translate([{"address": 0x10, "mnemonic": "zzzz", "op_str": "rax", "size": 1, "operands": [_reg(0)]}])
    assert ops[0].opcode.name == "UNSUPPORTED"


def test_bind_rejects_malformed_descs_and_unknown_mnemonics():
    t = Translator()
    assert t._bind("MOV", [{}], 0x10, 8) is None
    assert t._bind("NOSUCHMNEMONIC", [_reg(0)], 0x10, 8) is None


def test_try_body_rejects_unexpected_immediates():
    t = Translator()
    body = _body("COPY", ["f", 0, 8], [["f", 1, 8]])
    assert t._try_body(body, [_reg(0), _imm(5)], 0x10, 8) is None


def test_try_body_returns_none_when_no_slot_assignment_materializes():
    t = Translator()
    body = {
        "pattern": [["m", 0, 8, ["m", 0, 8]]],
        "ops": [["STORE", None, [["c", 0, 8], ["a", 0, 8], ["b", 0, 8]]]],
        "uniq": {},
    }
    too_narrow = _mem(s=4)
    assert t._try_body(body, [too_narrow], 0x10, 8) is None


def test_slot_assignments_skips_reuse_and_size_mismatch():
    t = Translator()
    slots = {0: (8, ["m", 0, 8]), 1: (8, ["m", 1, 8])}
    mems = [_mem(bo=0), _mem(bo=8)]
    got = t._slot_assignments(slots, [0, 1], mems, strict=False)
    assert got and all(set(a.values()) == {0, 1} for a in got)
    assert t._slot_assignments(slots, [0, 1], [_mem(bo=0, s=4)], strict=True) == []


def _materialize(t, name, out, ins, descs, pattern=None, uniq=None, addr=0x10, size=8):
    body = _body(name, out, ins, pattern, uniq)
    imm = [d for d in descs if d["t"] == "i"]
    mems = [d for d in descs if d["t"] == "m"]
    regs = [d for d in descs if d["t"] == "r"]
    slots = {e[1]: (e[2], e[3]) for e in body["pattern"] if e[0] == "m"}
    assign = {e[1]: i for i, e in enumerate(body["pattern"]) if e[0] == "m" and e[3][0] != "rb"}
    return t._materialize(body, slots, assign, mems, imm, regs, addr, size)


def test_materialize_register_and_unique_tokens():
    t = Translator()
    ops = _materialize(t, "COPY", ["u", 0], [["r", 5, 8]], [_reg(0)], uniq={0: [0x100, 4]})
    assert ops and ops[0].output.space.name == "unique" and ops[0].output.offset == 0x100
    ops = _materialize(t, "COPY", ["r", 5, 8], [["f", 0, 8]], [_reg(0)])
    assert ops[0].output.space is REGISTER and ops[0].inputs[0].offset == 0
    ops = _materialize(t, "COPY", ["f", 0, 8], [["h", 0, 2, 4]], [_reg(0)])
    assert ops[0].inputs[0].offset == 4


def test_materialize_constant_tokens():
    t = Translator()
    ops = _materialize(t, "COPY", ["c", 7, 2], [["L", 8]], [_reg(0)])
    assert ops[0].output.offset == 7
    assert ops[0].inputs[0].offset == 0x10
    ops = _materialize(t, "COPY", ["N", 4], [["i", 0, 4]], [_reg(0), _imm(9)])
    assert ops[0].output.offset == 0x18
    assert ops[0].inputs[0].offset == 9
    ops = _materialize(t, "COPY", ["I", 8], [["J", 8]], [_reg(0), _imm(0x33)])
    assert ops[0].output.space.name == "ram" and ops[0].output.offset == 0x33
    assert ops[0].inputs[0].offset == 0x18
    ops = _materialize(t, "COPY", ["K", 8], [["U", 77, 2]], [_reg(0)])
    assert ops[0].output.offset == 0x10
    assert ops[0].inputs[0].offset == 77
    ops = _materialize(t, "COPY", ["U", 77, 2], [["L", 8]], [_reg(0)])
    assert ops[0].output.offset == 77
    assert ops[0].inputs[0].offset == 0x10


def test_materialize_memory_pointer_tokens():
    t = Translator()
    ops = _materialize(t, "COPY", ["P", 0, 8], [["Q", 0, 8]], [_mem()], pattern=[["m", 0, 8, ["m", 0, 8]]])
    assert ops[0].output.offset == 7
    assert ops[0].inputs[0].offset == 7
    ops = _materialize(
        t, "COPY", ["P", 0, 8], [["Q", 0, 8]], [_mem(rip=True, di=5)], pattern=[["m", 0, 8, ["m", 0, 8]]]
    )
    assert ops[0].output.offset == 0x10 + 8 + 5
    ops = _materialize(t, "COPY", ["S", 8], [["c", 1, 8]], [_reg(0)])
    assert ops[0].output.offset > 0


def test_materialize_slot_tokens():
    t = Translator()
    pattern = [["m", 0, 8, ["m", 0, 8]]]
    ops = _materialize(
        t,
        "COPY",
        ["f", 0, 8],
        [["A", 0, 8], ["b", 0, 8], ["x", 0, 8], ["d", 0, 4], ["s", 0, 4]],
        [_mem(), _reg(0)],
        pattern=pattern,
    )
    assert ops
    offsets = [vn.offset for vn in ops[0].inputs]
    assert offsets == [13, 13, 21, 7, 1]


def test_materialize_a_token_forms():
    t = Translator()
    pattern = [["m", 0, 8, ["m", 0, 8]]]
    ops = _materialize(t, "COPY", ["f", 0, 8], [["a", 0, 8]], [_mem(), _reg(0)], pattern=pattern)
    assert ops[0].inputs[0].space.name == "unique"
    ops = _materialize(
        t, "COPY", ["f", 0, 8], [["a", 0, 8]], [_mem(f="N", di=9), _reg(0)], pattern=[["m", 0, 8, ["N", 0]]]
    )
    assert ops[0].inputs[0].space.name == "ram" and ops[0].inputs[0].offset == 9
    ops = _materialize(
        t, "COPY", ["f", 0, 8], [["a", 0, 8]], [_mem(f="c", di=3), _reg(0)], pattern=[["m", 0, 8, ["c", 0]]]
    )
    assert ops[0].inputs[0].offset == 3


def test_materialize_rb_slot_falls_back_to_unique_temp():
    t = Translator()
    pattern = [["m", 0, 8, ["m", 0, 8]], ["m", 1, 4, ["rb", 0]]]
    ops = _materialize(t, "COPY", ["f", 0, 8], [["a", 1, 4]], [_mem(bo=0), _reg(0)], pattern=pattern)
    assert ops[0].inputs[0].space.name == "unique"


def test_materialize_m_token_forms():
    t = Translator()
    ops = _materialize(
        t, "COPY", ["f", 0, 8], [["m", 0, 4]], [_mem(f="N", di=11), _reg(0)], pattern=[["m", 0, 8, ["N", 0]]]
    )
    assert ops[0].inputs[0].offset == 11
    ops = _materialize(
        t, "COPY", ["f", 0, 8], [["m", 0, 4]], [_mem(f="c", di=2), _reg(0)], pattern=[["m", 0, 8, ["c", 0]]]
    )
    assert ops[0].inputs[0].offset == 2
    assert (
        _materialize(t, "COPY", ["f", 0, 8], [["m", 0, 4]], [_mem(), _reg(0)], pattern=[["m", 0, 8, ["m", 0, 8]]])
        is None
    )


def test_materialize_s_token_defaults_scale_to_one():
    t = Translator()
    ops = _materialize(
        t, "COPY", ["f", 0, 8], [["s", 0, 4]], [_mem(sc=None), _reg(0)], pattern=[["m", 0, 8, ["m", 0, 8]]]
    )
    assert ops[0].inputs[0].offset == 1


def test_collect_targets_handles_objects_and_bad_hex():
    t = Translator()
    obj = SimpleNamespace(address=0x200, mnemonic="jmp", op_str="0xZZ", size=2)
    obj2 = SimpleNamespace(address=0x200, mnemonic="call", op_str="0x300", size=5)
    targets = t._collect_targets([obj, obj2], 0)
    assert 0x300 in targets
    assert 0x202 in targets


def test_call_indirect_forms():
    ops = _ops((0x10, "call", "rax", 3))
    assert ops[0].opcode.name == "CALLIND" and ops[0].inputs[0].space is REGISTER
    ops = _ops((0x20, "call", "qword ptr [rax]", 3))
    assert ops[0].opcode.name == "LOAD"
    assert ops[1].opcode.name == "CALLIND"


def test_jump_indirect_and_unparseable_forms():
    ops = _ops((0x10, "jmp", "rax", 3))
    assert ops[0].opcode.name == "BRANCHIND"
    ops = _ops((0x10, "jmp", "qword ptr [rax]", 3))
    assert ops[0].opcode.name == "BRANCHIND"
    ops = _ops((0x10, "jmp", "", 1))
    assert ops[0].opcode.name == "BRANCH"


def test_cond_jump_without_flags_or_target():
    ops = _ops((0x10, "jne", "nosuchtarget", 2))
    assert ops == []
    ops = _ops((0x10, "je", "0x30", 2))
    assert ops[0].opcode.name == "CBRANCH"
    assert ops[0].inputs[0].space.name == "register"


def test_push_immediate_and_memory_forms():
    ops = _ops((0x10, "push", "0x10", 2))
    assert ops[0].opcode.name == "INT_SUB" and ops[1].opcode.name == "STORE"
    ops = _ops((0x10, "push", "qword ptr [rax]", 3))
    assert ops[1].opcode.name == "STORE"


def test_stos_forms_cover_all_widths():
    for mnem, step in (("stosb", 1), ("stosd", 4), ("stosq", 8)):
        ops = _ops((0x10, mnem, "", 1))
        assert ops[0].opcode.name == "STORE"
        assert ops[1].opcode.name == "INT_ADD"
        assert ops[1].inputs[1].offset == step


def test_cmp_operand_shapes():
    ops = _ops((0x10, "cmp", "rax, 5", 3))
    assert ops[0].opcode.name == "INT_SUB" and ops[0].inputs[1].offset == 5
    ops = _ops((0x10, "cmp", "5, rax", 3))
    assert ops[0].inputs[0].offset == 5
    ops = _ops((0x10, "cmp", "qword ptr [rax], 0", 4))
    assert ops[0].opcode.name == "LOAD" and ops[1].opcode.name == "INT_SUB"
    ops = _ops((0x10, "cmp", "rax, qword ptr [rbx]", 4))
    assert ops[0].opcode.name == "LOAD" and ops[1].opcode.name == "INT_SUB"
    ops = _ops((0x10, "cmp", "rax", 1))
    assert ops[0].opcode.name == "INT_SUB" and ops[0].inputs == []


def test_test_operand_shapes():
    ops = _ops((0x10, "test", "rax, 8", 3))
    assert ops[0].opcode.name == "INT_AND" and ops[0].inputs[1].offset == 8
    ops = _ops((0x10, "test", "rax", 1))
    assert ops[0].opcode.name == "INT_AND" and ops[0].output is None


def test_lea_operand_shapes():
    ops = _ops((0x10, "lea", "rax, [rbx + rcx * 4]", 4))
    assert ops[0].opcode.name == "PTRADD" and ops[0].inputs[2].offset == 4
    ops = _ops((0x10, "lea", "rax, [rbx + 0x10]", 4))
    assert ops[0].opcode.name == "INT_ADD" and ops[0].inputs[1].offset == 0x10
    ops = _ops((0x10, "lea", "rax, [rbx]", 4))
    assert ops[0].opcode.name == "COPY"
    ops = _ops((0x10, "lea", "rax", 4))
    assert ops == []


def test_alu_unary_forms():
    for mnem, opname in (("inc", "INT_ADD"), ("dec", "INT_SUB"), ("not", "INT_NEGATE"), ("neg", "INT_2COMP")):
        ops = _ops((0x10, mnem, "rax", 1))
        assert ops[0].opcode.name == opname
    assert _ops((0x10, "mov", "rax", 1)) == []
    assert _ops((0x10, "nop", "rax, rbx", 2)) == []


def test_mov_absolute_address_forms():
    ops = _ops((0x10, "mov", "rax, qword ptr [0x1234]", 7))
    assert ops[0].opcode.name == "LOAD" and ops[0].inputs[1].offset == 0
    ops = _ops((0x10, "mov", "qword ptr [0x1234], rax", 7))
    assert ops[0].opcode.name == "STORE" and ops[0].inputs[1].offset == 0


def test_movzx_and_movsx_shapes():
    ops = _ops((0x10, "movzx", "rax, qword ptr [0x1234]", 7))
    assert ops[0].opcode.name == "LOAD" and ops[1].opcode.name == "INT_ZEXT"
    ops = _ops((0x10, "movsx", "rax, rbx", 3))
    assert ops[0].opcode.name == "INT_SEXT"


def test_alu_loads_from_absolute_address():
    ops = _ops((0x10, "add", "rax, qword ptr [0x1234]", 7))
    assert ops[0].opcode.name == "LOAD" and ops[1].opcode.name == "INT_ADD"


def test_parse_operand_edges():
    t = Translator()
    assert t._parse_operand("") == ("unknown", "", 0)
    assert t._parse_operand("[rbx]")[0] == "mem"
    assert t._parse_operand("0xZZ") == ("imm", 0, 0)
    assert t._parse_operand("nosuchreg")[0] == "reg"


def test_parse_mem_ref_edges():
    t = Translator()
    assert t._parse_mem_ref("[!!!bad!!!]")["base"] is None
    parts = t._parse_mem_ref("[rax + rbx * 4]")
    assert parts["base"] == "rax" and parts["index"] == "rbx" and parts["scale"] == 4
    parts = t._parse_mem_ref("[rax - 0x10]")
    assert parts["disp"] == -0x10


def test_reg_offset_unknown_register_maps_to_zero():
    t = Translator()
    vn = t._varnode_for_reg("nosuchreg")
    assert vn.space is REGISTER and vn.offset == 0


def test_varnode_predicates():
    assert Varnode.var("rax", 8).is_register()
    ram_vn = Varnode(RAM, 0, 8)
    assert ram_vn.is_memory() and not ram_vn.is_unique()
    assert Varnode(UNIQUE, 0, 8).is_unique()


def test_frame_setup_elision_via_capstone_objects():
    insns = [
        SimpleNamespace(address=0x10, mnemonic="push", op_str="rbp", size=1),
        SimpleNamespace(address=0x11, mnemonic="mov", op_str="rbp, rsp", size=3),
    ]
    assert Translator().translate(insns, base_addr=0x10) == []


def test_typed_nop_with_operands_returns_empty():
    ops = Translator().translate(
        [{"address": 0x10, "mnemonic": "nop", "op_str": "rax", "size": 1, "operands": [_reg(0)]}]
    )
    assert ops == []


def test_jump_immediate_target():
    ops = _ops((0x10, "jmp", "0x30", 2))
    assert ops[0].opcode.name == "BRANCH" and ops[0].addr == 0x30


def test_try_body_skips_none_outputs_and_unknown_slot_tokens():
    t = Translator()
    body = _body("STORE", None, [["c", 0, 8], ["f", 0, 8], ["f", 0, 8]])
    assert t._try_body(body, [_reg(0)], 0x10, 8) is not None
    body = _body("COPY", ["f", 0, 8], [["a", 7, 8]])
    assert t._try_body(body, [_reg(0)], 0x10, 8) is None


def test_materialize_rejects_immediate_tokens_without_immediates():
    t = Translator()
    assert _materialize(t, "COPY", ["f", 0, 8], [["i", 0, 4]], [_reg(0)]) is None
    assert _materialize(t, "COPY", ["f", 0, 8], [["I", 8]], [_reg(0)]) is None


def test_materialize_rejects_unknown_token_and_opcode_and_dead_output():
    t = Translator()
    assert _materialize(t, "COPY", ["f", 0, 8], [["Z", 0, 4]], [_reg(0)]) is None
    assert _materialize(t, "BOGUS", ["f", 0, 8], [["f", 0, 8]], [_reg(0)]) is None
    assert _materialize(t, "COPY", ["i", 0, 4], [["f", 0, 8]], [_reg(0)]) is None


def test_parse_operand_bare_bracket_fallback():
    got = Translator()._parse_operand("[rax")
    assert got[0] == "mem" and got[1] == "[rax"


def test_mov_fallbacks_for_unparseable_memory():
    ops = _ops((0x10, "mov", "rax, qword ptr [!bad!]", 5))
    assert ops[0].opcode.name == "LOAD"
    ops = _ops((0x10, "mov", "qword ptr [!bad!], rax", 5))
    assert ops[0].opcode.name == "STORE"


def test_movzx_register_and_indexed_memory_sources():
    ops = _ops((0x10, "movzx", "rax, rbx", 3))
    assert ops[0].opcode.name == "INT_ZEXT"
    ops = _ops((0x10, "movzx", "rax, qword ptr [rbx+0x10]", 5))
    assert ops[0].opcode.name == "INT_ADD"
    assert ops[1].opcode.name == "LOAD"
    assert ops[2].opcode.name == "INT_ZEXT"


def test_alu_indexed_memory_source_and_unmatched_fallthrough():
    ops = _ops((0x10, "add", "rax, qword ptr [rbx+0x10]", 5))
    assert ops[0].opcode.name == "INT_ADD"
    assert ops[1].opcode.name == "LOAD"
    ops = _ops((0x10, "add", "5, 6", 3))
    assert ops == []


def test_call_unknown_target_falls_back_to_const():
    ops = _ops((0x10, "call", "", 1))
    assert ops[0].opcode.name == "CALLIND"
    assert ops[0].inputs[0].offset == 0


def test_cond_jump_after_test_with_unmapped_mnemonic_uses_eflags():
    t = Translator()
    t._last_flags = ("test", Varnode.var("rax", 8), Varnode.const(8))
    ops = t._translate_cond_jump({}, "ja", "0x30", 0x10, set())
    assert ops[-1].opcode.name == "CBRANCH"


def test_cmp_register_register_pair():
    ops = _ops((0x10, "cmp", "rax, rbx", 3))
    assert ops[0].opcode.name == "INT_SUB"
    assert ops[0].inputs[0].offset == 0 and ops[0].inputs[1].offset == 24


def test_alu_register_register_pair():
    ops = _ops((0x10, "add", "rax, rbx", 3))
    assert ops[0].opcode.name == "INT_ADD"
    assert ops[0].inputs == ops[0].inputs and ops[0].output is not None


def test_try_body_tolerates_none_input_token():
    t = Translator()
    body = _body("COPY", ["f", 0, 8], [None])
    assert t._try_body(body, [_reg(0)], 0x10, 8) is None


def test_translate_typed_prefix_and_nop_helpers():
    t = Translator()
    assert t._translate_typed("nop", [_reg(0)], "rax", 0x10, set(), 1) == []
    ops = t._translate_typed("lock add", [_reg(0)], "rax, rbx", 0x10, set(), 1)
    assert ops[0].opcode.name == "UNSUPPORTED"
