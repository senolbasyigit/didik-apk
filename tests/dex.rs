use didik_apk::dex::{
    Dex, Flow, Format, Holder, Index, Insn, Instructions, OPCODES, Payload, Regs, Value,
    access_flags, encode_mutf8, is_dex, to_descriptor, to_java,
};
use didik_core::hash::adler32;
use didik_core::mutate::storm;

const V035: &[u8] = include_bytes!("data/samples-035.dex");
const V037: &[u8] = include_bytes!("data/samples-037.dex");
const V038: &[u8] = include_bytes!("data/samples-038.dex");
const V039: &[u8] = include_bytes!("data/samples-039.dex");
const V041: &[u8] = include_bytes!("data/samples-041.dex");
const ALL: [(u16, &[u8]); 5] = [(35, V035), (37, V037), (38, V038), (39, V039), (41, V041)];

const SAMPLES: &str = "org.example.harbor.Samples";

/// A field or method of `Samples` by name.
fn method<'a>(dex: &Dex<'a>, name: &str) -> (u32, bool, didik_apk::dex::Code<'a>) {
    let class = dex.find_class(SAMPLES).unwrap();
    let data = dex.class_data(&class).unwrap();
    let m = data
        .methods()
        .find(|m| dex.name(dex.method(m.id).unwrap().name) == name)
        .unwrap();
    (m.id, m.access & 8 != 0, dex.code(m).unwrap().unwrap())
}

#[test]
fn headers_and_hashes() {
    for (version, data) in ALL {
        let dex = Dex::parse(data).unwrap();
        assert_eq!(dex.header.version, version);
        assert!(dex.problems.is_empty(), "{:?}", dex.problems);
        assert_eq!(dex.computed_checksum(), dex.header.checksum);
        assert_eq!(dex.computed_signature(), dex.header.signature);
        assert_eq!(dex.header.container_size.is_some(), version == 41);
        assert_eq!(dex.map.first().unwrap().kind, 0);
    }
}

#[test]
fn version_040_differs_only_in_the_magic() {
    let mut data = V039.to_vec();
    data[4..7].copy_from_slice(b"040");
    assert_eq!(Dex::parse(&data).unwrap().header.version, 40);
    for bad in [b"034", b"042"] {
        data[4..7].copy_from_slice(bad);
        assert!(Dex::parse(&data).is_err());
    }
    data[4..7].copy_from_slice(b"03x");
    assert!(!is_dex(&data));
}

#[test]
fn instruction_lengths_fill_every_method() {
    for (_, data) in ALL {
        let dex = Dex::parse(data).unwrap();
        let mut bodies = dex.bodies();
        let mut count = 0;
        for body in &mut bodies {
            let units: u32 = body.code.instructions().map(|i| i.unwrap().units).sum();
            assert_eq!(units, body.code.units());
            count += 1;
        }
        assert!(bodies.problems.is_empty());
        assert!(count >= 15, "{count} methods");
    }
}

#[test]
fn strings_keep_what_text_cannot() {
    let dex = Dex::parse(V035).unwrap();
    let encoded = {
        let mut e = encode_mutf8("tab\tnul\0emoji\u{1f6a2}lone");
        e.extend([0xed, 0xa0, 0xbd]);
        e
    };
    let s = (0..dex.strings.count)
        .map(|i| dex.string(i).unwrap())
        .find(|s| s.is(&encoded))
        .unwrap();
    assert_eq!(s.text(), "tab\tnul\0emoji\u{1f6a2}lone\u{fffd}");
    let units = s.units().unwrap();
    assert_eq!(units.len(), s.utf16_len as usize);
    assert_eq!(units.last(), Some(&0xd83d));
    assert_eq!(s.prefix(3), "tab...");
    let at = s.span().offset as usize;
    let end = at + s.span().len as usize;
    assert_eq!(data_end(V035, end), 0);
    assert_eq!(V035[at], s.utf16_len as u8);
}

fn data_end(data: &[u8], end: usize) -> u8 {
    data[end - 1]
}

#[test]
fn static_values_have_the_right_types() {
    let dex = Dex::parse(V035).unwrap();
    let class = dex.find_class(SAMPLES).unwrap();
    let data = dex.class_data(&class).unwrap();
    let values = dex.static_values(&class).unwrap();
    let value = |name: &str| {
        let i = data
            .static_fields
            .iter()
            .position(|f| dex.name(dex.field(f.id).unwrap().name) == name)
            .unwrap();
        values[i].clone()
    };
    assert_eq!(value("SMALL"), Value::Byte(-7));
    assert_eq!(value("SHORT"), Value::Short(-3000));
    assert_eq!(value("LETTER"), Value::Char(0x131));
    assert_eq!(value("NUMBER"), Value::Int(0x1234_5678));
    assert_eq!(value("WIDE"), Value::Long(0x1122_3344_5566_7788));
    assert_eq!(value("FRACTION"), Value::Float(1.5));
    assert_eq!(value("PRECISE"), Value::Double(-0.1));
    assert_eq!(value("YES"), Value::Boolean(true));
    assert!(matches!(value("TEXT"), Value::String(_)));
}

#[test]
fn switches_lead_to_instructions() {
    let dex = Dex::parse(V035).unwrap();
    for (name, keys) in [
        ("packed", vec![1, 2, 3, 4]),
        ("sparse", vec![-500, 7, 100_000]),
    ] {
        let (_, _, code) = method(&dex, name);
        let insns: Vec<_> = code.instructions().map(Result::unwrap).collect();
        let switch = insns.iter().find(|i| i.flow() == Flow::Switch).unwrap();
        let table = insns
            .iter()
            .find(|i| Some(i.address) == switch.target())
            .unwrap();
        let cases: Vec<_> = table.payload.unwrap().cases().collect();
        assert_eq!(cases.iter().map(|c| c.0).collect::<Vec<_>>(), keys);
        for (_, branch) in cases {
            let to = switch.address.checked_add_signed(branch).unwrap();
            assert!(insns.iter().any(|i| i.address == to));
        }
    }
}

#[test]
fn handlers_lines_and_names() {
    let dex = Dex::parse(V035).unwrap();
    let (id, is_static, code) = method(&dex, "guarded");
    let types: Vec<_> = code
        .handlers
        .iter()
        .flat_map(|h| &h.catches)
        .map(|c| dex.type_name(c.ty))
        .collect();
    assert!(types.contains(&"Ljava/lang/NumberFormatException;".to_owned()));
    assert!(code.handlers.iter().any(|h| h.catch_all.is_some()));
    assert!(code.tries.iter().all(|t| t.end() <= code.units()));

    let debug = dex.debug_info(&code, id, is_static).unwrap().unwrap();
    let names: Vec<_> = debug
        .parameters
        .iter()
        .map(|n| dex.name(n.unwrap()))
        .collect();
    assert_eq!(names, ["text", "out"]);
    let source = include_str!("data/harbor/java/org/example/harbor/Samples.java");
    let line = 1 + source
        .lines()
        .position(|l| l.contains("synchronized (lock)"))
        .unwrap();
    assert_eq!(debug.line_at(0), Some(line as u32));
    assert!(
        debug
            .locals
            .iter()
            .any(|l| l.is_this && l.register == code.first_argument())
    );
    let caught = debug.locals.iter().filter_map(|l| Some(dex.name(l.name?)));
    assert!(caught.filter(|n| n == "e").count() >= 2);
}

#[test]
fn call_sites_and_polymorphic_calls() {
    let dex = Dex::parse(V039).unwrap();
    assert_eq!((dex.call_sites.count, dex.method_handles.count), (2, 3));
    let site = dex.call_site(0).unwrap();
    assert!(matches!(site[0], Value::MethodHandle(1)));
    assert!(
        dex.method_handle_name(1)
            .starts_with("invoke-static@Ljava/lang/invoke/StringConcatFactory;")
    );
    let (_, _, code) = method(&dex, "exact");
    let call = code
        .instructions()
        .map(Result::unwrap)
        .find(|i| i.op.index == Index::Polymorphic)
        .unwrap();
    assert_eq!(call.units, 4);
    assert_eq!(
        dex.proto_name(call.proto.unwrap()),
        "(Ljava/lang/String;J)I"
    );
}

#[test]
fn annotations_are_read() {
    let dex = Dex::parse(V037).unwrap();
    let class = dex.find_class("Lorg/example/harbor/Samples;").unwrap();
    let directory = dex.annotations(&class).unwrap();
    let set = dex.annotation_set(directory.class).unwrap();
    let text: Vec<_> = set
        .iter()
        .map(|a| dex.annotation_text(&a.annotation))
        .collect();
    let note = text.iter().find(|t| t.contains("$Note;(")).unwrap();
    assert!(note.contains("numbers = {1, -2, 300000}"), "{note}");
    assert!(
        note.contains("kind = .enum Lorg/example/harbor/Samples$Kind;->SECOND:"),
        "{note}"
    );
    assert!(note.contains("type = [I"), "{note}");
    assert!(!directory.methods.is_empty());
}

#[test]
fn listings_show_offsets_and_can_be_cut() {
    let dex = Dex::parse(V035).unwrap();
    let class = dex.find_class(SAMPLES).unwrap();
    let (text, cut) = dex.class_text(&class, 1 << 20);
    assert!(!cut);
    for part in [
        ".class public Lorg/example/harbor/Samples;",
        ".field static final WIDE:J = 1234605616436508552L",
        ".method static native measure(JD)I",
        "packed-switch p1, ",
        ".catch Ljava/lang/NumberFormatException; {",
        "\"tab\\tnul\\u{0}emoji\u{1f6a2}lone\u{fffd}\"",
        ".param 0, \"text\"",
    ] {
        assert!(text.contains(part), "{part} is missing in\n{text}");
    }
    // The offset in front of an instruction is where its bytes are.
    let line = text.lines().find(|l| l.contains(": return-void")).unwrap();
    let offset = usize::from_str_radix(line.trim().split(' ').next().unwrap(), 16).unwrap();
    assert_eq!(V035[offset..offset + 2], [0x0e, 0]);
    let (short, cut) = dex.class_text(&class, 500);
    assert!(cut && short.len() <= 500);
}

/// One instruction of every format, packed by hand from the documentation.
#[test]
fn operands_of_every_format() {
    let decode = |bytes: &[u8]| {
        let insns: Vec<_> = Instructions::new(bytes, 0).map(Result::unwrap).collect();
        assert_eq!(insns.len(), 1, "{bytes:x?}");
        let i = insns[0];
        let regs: Vec<_> = i.regs.iter().collect();
        (i.op.format, regs, i.literal, i.branch, i.index, i.proto)
    };
    use Format::*;
    let cases: &[(&[u8], _)] = &[
        (&[0x00, 0], (F10x, vec![], None, None, None, None)),
        (&[0x01, 0x21], (F12x, vec![1, 2], None, None, None, None)),
        (&[0x12, 0xf3], (F11n, vec![3], Some(-1), None, None, None)),
        (&[0x0f, 0xfe], (F11x, vec![254], None, None, None, None)),
        (&[0x28, 0xfe], (F10t, vec![], None, Some(-2), None, None)),
        (
            &[0x29, 0, 0x00, 0x80],
            (F20t, vec![], None, Some(-32768), None, None),
        ),
        (
            &[0x02, 1, 0x34, 0x12],
            (F22x, vec![1, 0x1234], None, None, None, None),
        ),
        (
            &[0x38, 5, 0x10, 0],
            (F21t, vec![5], None, Some(16), None, None),
        ),
        (
            &[0x16, 5, 0xff, 0xff],
            (F21s, vec![5], Some(-1), None, None, None),
        ),
        (
            &[0x15, 5, 0x80, 0xbf],
            (F21h, vec![5], Some(-0x4080_0000), None, None, None),
        ),
        (
            &[0x19, 5, 0xf0, 0x3f],
            (F21h, vec![5], Some(0x3ff0 << 48), None, None, None),
        ),
        (
            &[0x1a, 5, 0xff, 0xff],
            (F21c, vec![5], None, None, Some(0xffff), None),
        ),
        (
            &[0x90, 1, 2, 3],
            (F23x, vec![1, 2, 3], None, None, None, None),
        ),
        (
            &[0xd8, 1, 2, 0x80],
            (F22b, vec![1, 2], Some(-128), None, None, None),
        ),
        (
            &[0x32, 0x21, 0xfd, 0xff],
            (F22t, vec![1, 2], None, Some(-3), None, None),
        ),
        (
            &[0xd0, 0x21, 0xfd, 0xff],
            (F22s, vec![1, 2], Some(-3), None, None, None),
        ),
        (
            &[0x52, 0x21, 7, 0],
            (F22c, vec![1, 2], None, None, Some(7), None),
        ),
        (
            &[0x2a, 0, 0, 0, 0xff, 0xff],
            (F30t, vec![], None, Some(-65536), None, None),
        ),
        (
            &[0x03, 0, 1, 2, 3, 4],
            (F32x, vec![0x201, 0x403], None, None, None, None),
        ),
        (
            &[0x17, 9, 0, 0, 0, 0x80],
            (F31i, vec![9], Some(i32::MIN.into()), None, None, None),
        ),
        (
            &[0x26, 9, 8, 0, 0, 0],
            (F31t, vec![9], None, Some(8), None, None),
        ),
        (
            &[0x1b, 9, 1, 0, 1, 0],
            (F31c, vec![9], None, None, Some(0x1_0001), None),
        ),
        (
            &[0x6e, 0x5e, 7, 0, 0xba, 0xdc],
            (F35c, vec![10, 11, 12, 13, 14], None, None, Some(7), None),
        ),
        (
            &[0x74, 3, 7, 0, 0xfe, 0xff],
            (F3rc, vec![0xfffe, 0xffff], None, None, Some(7), None),
        ),
        (
            &[0xfa, 0x20, 7, 0, 0x21, 0, 9, 0],
            (F45cc, vec![1, 2], None, None, Some(7), Some(9)),
        ),
        (
            &[0xfb, 2, 7, 0, 4, 0, 9, 0],
            (F4rcc, vec![4, 5], None, None, Some(7), Some(9)),
        ),
        (
            &[0x18, 1, 1, 2, 3, 4, 5, 6, 7, 8],
            (F51l, vec![1], Some(0x0807_0605_0403_0201), None, None, None),
        ),
    ];
    for (bytes, expected) in cases {
        assert_eq!(&decode(bytes), expected, "{bytes:x?}");
    }
    let formats: std::collections::HashSet<_> = cases.iter().map(|c| c.1.0).collect();
    let used: std::collections::HashSet<_> = OPCODES.iter().flatten().map(|o| o.format).collect();
    assert_eq!(formats, used);
}

#[test]
fn every_opcode_has_its_documented_length() {
    let mut bytes = [0u8; 12];
    let mut known = 0;
    for (code, op) in OPCODES.iter().enumerate() {
        bytes[0] = code as u8;
        let first = Instructions::new(&bytes, 0).next().unwrap();
        match op {
            Some(op) => {
                assert_eq!(first.unwrap().units, op.format.units(), "{}", op.name);
                known += 1;
            }
            None => assert!(first.is_err()),
        }
    }
    // 218 from the start, six more for method handles and call sites.
    assert_eq!(known, 224);
}

#[test]
fn payload_tables() {
    fn one(bytes: &[u8]) -> didik_core::Result<Insn<'_>> {
        Instructions::new(bytes, 0).next().unwrap()
    }
    let odd = one(&[0, 3, 1, 0, 3, 0, 0, 0, 1, 2, 0xff, 0]).unwrap();
    assert_eq!(odd.units, 6);
    assert_eq!(
        odd.payload.unwrap().elements().collect::<Vec<_>>(),
        [1, 2, -1]
    );
    assert!(matches!(
        odd.payload,
        Some(Payload::FillArray { width: 1, .. })
    ));
    // Sizes that do not fit, up to the largest product.
    assert!(one(&[0, 3, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]).is_err());
    assert!(one(&[0, 1, 9, 0, 0, 0, 0, 0]).is_err());
    assert!(one(&[0, 4, 0, 0]).is_err());
    assert!(one(&[0x6e, 0x60, 0, 0, 0, 0]).is_err());
    let empty = one(&[0, 3, 0, 0, 5, 0, 0, 0]).unwrap();
    assert_eq!(empty.payload.unwrap().elements().count(), 0);
}

#[test]
fn a_range_near_the_top_does_not_wrap() {
    let r = Regs::Range {
        start: 0xfffe,
        count: 9,
    };
    assert_eq!(r.iter().collect::<Vec<_>>(), [0xfffe, 0xffff]);
}

#[test]
fn names_convert() {
    assert_eq!(to_descriptor("a.b.C"), "La/b/C;");
    assert_eq!(to_descriptor("[I"), "[I");
    assert_eq!(to_java("[[Ljava/lang/String;"), "java.lang.String[][]");
    assert_eq!(to_java("J"), "long");
    assert_eq!(
        access_flags(0x1_0009, Holder::Method),
        "public static constructor"
    );
    assert_eq!(access_flags(0x40, Holder::Field), "volatile");
    assert_eq!(access_flags(0x40, Holder::Method), "bridge");
}

#[test]
fn containers_hold_several_files() {
    let mut data = V041.to_vec();
    let start = data.len() as u32;
    let mut second = V041[..0x78].to_vec();
    second[32..36].copy_from_slice(&0x78u32.to_le_bytes());
    second[0x74..0x78].copy_from_slice(&start.to_le_bytes());
    data.extend(&second);
    let total = data.len() as u32;
    for at in [0x70, start as usize + 0x70] {
        data[at..at + 4].copy_from_slice(&total.to_le_bytes());
    }
    let all = Dex::parse_all(&data).unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[1].header.span.offset, u64::from(start));
    assert!(all[1].find_class(SAMPLES).is_some());
    // Before version 41 anything after the file is only reported.
    let mut old = V035.to_vec();
    old.extend(V035);
    let all = Dex::parse_all(&old).unwrap();
    assert_eq!((all.len(), all[0].problems.len()), (1, 1));
}

#[test]
fn tables_past_the_end_are_cut_and_reported() {
    let mut data = V035.to_vec();
    data[56..60].copy_from_slice(&u32::MAX.to_le_bytes());
    let dex = Dex::parse(&data).unwrap();
    assert_eq!(dex.problems.len(), 1);
    assert!((dex.strings.count as usize) < data.len());
    assert!(dex.find_class(SAMPLES).is_some());
}

/// Many methods that all claim the same large body must not multiply the work.
#[test]
fn shared_bodies_do_not_multiply() {
    const METHODS: u32 = 60_000;
    const UNITS: u32 = 1 << 20;
    let mut data = V035[..0x70].to_vec();
    let class_at = data.len() as u32;
    data.resize(data.len() + 32, 0);
    let code_at = data.len() as u32;
    for v in [1u16, 0, 0, 0] {
        data.extend(v.to_le_bytes());
    }
    data.extend(0u32.to_le_bytes());
    data.extend(UNITS.to_le_bytes());
    data.resize(data.len() + UNITS as usize * 2, 0);
    let list_at = data.len() as u32;
    let uleb = |data: &mut Vec<u8>, mut v: u32| {
        while v > 0x7f {
            data.push(v as u8 | 0x80);
            v >>= 7;
        }
        data.push(v as u8);
    };
    for v in [0, 0, METHODS, 0] {
        uleb(&mut data, v);
    }
    for _ in 0..METHODS {
        for v in [0, 0, code_at] {
            uleb(&mut data, v);
        }
    }
    for at in (52..0x70).step_by(4) {
        data[at..at + 4].fill(0);
    }
    data[96..100].copy_from_slice(&1u32.to_le_bytes());
    data[100..104].copy_from_slice(&class_at.to_le_bytes());
    data[class_at as usize + 24..][..4].copy_from_slice(&list_at.to_le_bytes());
    let dex = Dex::parse(&data).unwrap();
    let mut bodies = dex.bodies();
    let seen = (&mut bodies).count();
    assert!((10..100).contains(&seen), "{seen}");
    assert_eq!(bodies.problems.len(), 1);
    let class = dex.class(0).unwrap();
    assert!(dex.class_text(&class, 1 << 30).1);
}

/// Reads everything that can be reached from a file.
fn explore(data: &[u8]) {
    let Ok(all) = Dex::parse_all(data) else {
        return;
    };
    for dex in all.iter().take(4) {
        for i in 0..dex.strings.count {
            if let Ok(s) = dex.string(i) {
                let _ = (s.units(), s.text(), s.span());
            }
        }
        for i in 0..dex.methods.count {
            dex.method_name(i);
        }
        for i in 0..dex.fields.count {
            dex.field_name(i);
        }
        for i in 0..dex.call_sites.count {
            dex.call_site_name(i);
        }
        for class in dex.class_defs() {
            dex.class_text(&class, 1 << 16);
            if let Ok(d) = dex.annotations(&class) {
                for (_, at) in d.parameters {
                    let _ = dex.annotation_set_refs(at);
                }
            }
        }
        for body in dex.bodies() {
            for insn in body.code.instructions().flatten() {
                let _ = (insn.target(), insn.span());
            }
        }
    }
}

#[test]
fn damaged_files_do_not_panic() {
    storm(&[V035, V039, V041], 1500, explore);
    for n in (0..V039.len()).step_by(7) {
        explore(&V039[..n]);
    }
}

/// Damage behind the checksum, so that the header does not hide it.
#[test]
fn damaged_bodies_do_not_panic() {
    storm(&[&V038[0x70..]], 3000, |tail| {
        let mut data = V038[..0x70].to_vec();
        data.extend(tail);
        let sum = adler32(&data[12..]);
        data[8..12].copy_from_slice(&sum.to_le_bytes());
        explore(&data);
    });
}
