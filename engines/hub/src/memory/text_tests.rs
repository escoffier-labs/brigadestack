use super::{is_word, is_word_table, lower_char, lower_char_table, py_lower, py_lower_table};

#[test]
fn ascii_shortcuts_match_python_tables() {
    let mut table_lower = String::new();
    for byte in 0..=127 {
        let c = char::from(byte);
        assert_eq!(
            c.is_ascii_alphanumeric() || c == '_',
            is_word_table(c),
            "word class at U+{byte:04X}",
        );

        table_lower.clear();
        lower_char_table(c, &mut table_lower);
        assert_eq!(
            c.to_ascii_lowercase().to_string(),
            table_lower,
            "lowercase at U+{byte:04X}",
        );
    }
}

#[test]
fn bmp_char_dispatch_matches_python_tables() {
    let mut actual = String::new();
    let mut expected = String::new();
    for c in (0..=0xffff).filter_map(char::from_u32) {
        let code_point = c as u32;
        assert_eq!(
            is_word(c),
            is_word_table(c),
            "word class at U+{code_point:04X}"
        );

        actual.clear();
        expected.clear();
        lower_char(c, &mut actual);
        lower_char_table(c, &mut expected);
        assert_eq!(actual, expected, "lowercase at U+{code_point:04X}");
    }
}

#[test]
fn lower_string_dispatch_matches_python_tables() {
    for (input, expected) in [
        ("ABC_09!\n", "abc_09!\n"),
        ("ASCII É İ", "ascii é i\u{307}"),
        ("AΣ", "aς"),
        ("AΣB", "aσb"),
        ("ΣA", "σa"),
        ("Σ", "σ"),
        ("AΣ\u{301}B", "aσ\u{301}b"),
        ("A\u{301}Σ.", "a\u{301}ς."),
    ] {
        assert_eq!(
            py_lower_table(input),
            expected,
            "table result for {input:?}"
        );
        assert_eq!(py_lower(input), expected, "lowercase for {input:?}");
    }
}
