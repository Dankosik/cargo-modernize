use crate::lib_scan::LibraryScanSnapshot;
use cargo_renew_core::inventory::{
    ItemKind, ReturnTypeFamily, StdMethodReturnEntry, StdReturnTypesFile,
};

struct SpecRow {
    name: &'static str,
    arity: usize,
    return_family: ReturnTypeFamily,
    canonical_return_type: &'static str,
    receiver_families: &'static [&'static str],
    expected_ret_substring: &'static str,
}

const CURATED_STD_METHODS: &[SpecRow] = &[
    SpecRow {
        name: "len",
        arity: 0,
        return_family: ReturnTypeFamily::Usize,
        canonical_return_type: "usize",
        receiver_families: &["slice_or_vec", "str_or_string", "collections", "os_str"],
        expected_ret_substring: "-> usize",
    },
    SpecRow {
        name: "is_empty",
        arity: 0,
        return_family: ReturnTypeFamily::Bool,
        canonical_return_type: "bool",
        receiver_families: &["slice_or_vec", "str_or_string", "collections", "os_str"],
        expected_ret_substring: "-> bool",
    },
    SpecRow {
        name: "capacity",
        arity: 0,
        return_family: ReturnTypeFamily::Usize,
        canonical_return_type: "usize",
        receiver_families: &["vec", "string", "collections"],
        expected_ret_substring: "-> usize",
    },
    SpecRow {
        name: "count_ones",
        arity: 0,
        return_family: ReturnTypeFamily::U32,
        canonical_return_type: "u32",
        receiver_families: &["any_int"],
        expected_ret_substring: "-> u32",
    },
    SpecRow {
        name: "count_zeros",
        arity: 0,
        return_family: ReturnTypeFamily::U32,
        canonical_return_type: "u32",
        receiver_families: &["any_int"],
        expected_ret_substring: "-> u32",
    },
    SpecRow {
        name: "leading_zeros",
        arity: 0,
        return_family: ReturnTypeFamily::U32,
        canonical_return_type: "u32",
        receiver_families: &["any_int"],
        expected_ret_substring: "-> u32",
    },
    SpecRow {
        name: "trailing_zeros",
        arity: 0,
        return_family: ReturnTypeFamily::U32,
        canonical_return_type: "u32",
        receiver_families: &["any_int"],
        expected_ret_substring: "-> u32",
    },
    SpecRow {
        name: "ilog2",
        arity: 0,
        return_family: ReturnTypeFamily::U32,
        canonical_return_type: "u32",
        receiver_families: &["any_int"],
        expected_ret_substring: "-> u32",
    },
    SpecRow {
        name: "ilog10",
        arity: 0,
        return_family: ReturnTypeFamily::U32,
        canonical_return_type: "u32",
        receiver_families: &["any_int"],
        expected_ret_substring: "-> u32",
    },
    SpecRow {
        name: "as_secs",
        arity: 0,
        return_family: ReturnTypeFamily::U64,
        canonical_return_type: "u64",
        receiver_families: &["duration"],
        expected_ret_substring: "-> u64",
    },
    SpecRow {
        name: "subsec_nanos",
        arity: 0,
        return_family: ReturnTypeFamily::U32,
        canonical_return_type: "u32",
        receiver_families: &["duration"],
        expected_ret_substring: "-> u32",
    },
    SpecRow {
        name: "subsec_millis",
        arity: 0,
        return_family: ReturnTypeFamily::U32,
        canonical_return_type: "u32",
        receiver_families: &["duration"],
        expected_ret_substring: "-> u32",
    },
    SpecRow {
        name: "subsec_micros",
        arity: 0,
        return_family: ReturnTypeFamily::U32,
        canonical_return_type: "u32",
        receiver_families: &["duration"],
        expected_ret_substring: "-> u32",
    },
    SpecRow {
        name: "as_millis",
        arity: 0,
        return_family: ReturnTypeFamily::U128,
        canonical_return_type: "u128",
        receiver_families: &["duration"],
        expected_ret_substring: "-> u128",
    },
    SpecRow {
        name: "as_micros",
        arity: 0,
        return_family: ReturnTypeFamily::U128,
        canonical_return_type: "u128",
        receiver_families: &["duration"],
        expected_ret_substring: "-> u128",
    },
    SpecRow {
        name: "as_nanos",
        arity: 0,
        return_family: ReturnTypeFamily::U128,
        canonical_return_type: "u128",
        receiver_families: &["duration"],
        expected_ret_substring: "-> u128",
    },
    SpecRow {
        name: "elapsed",
        arity: 0,
        return_family: ReturnTypeFamily::Duration,
        canonical_return_type: "core::time::Duration",
        receiver_families: &["instant"],
        expected_ret_substring: "-> Duration",
    },
    SpecRow {
        name: "as_bytes",
        arity: 0,
        return_family: ReturnTypeFamily::ByteSliceRef,
        canonical_return_type: "&[u8]",
        receiver_families: &["str_or_string", "c_str"],
        expected_ret_substring: "-> &[u8]",
    },
    SpecRow {
        name: "as_str",
        arity: 0,
        return_family: ReturnTypeFamily::StrRef,
        canonical_return_type: "&str",
        receiver_families: &["string", "chars"],
        expected_ret_substring: "-> &str",
    },
    SpecRow {
        name: "trim",
        arity: 0,
        return_family: ReturnTypeFamily::StrRef,
        canonical_return_type: "&str",
        receiver_families: &["str_or_string"],
        expected_ret_substring: "-> &str",
    },
    SpecRow {
        name: "trim_start",
        arity: 0,
        return_family: ReturnTypeFamily::StrRef,
        canonical_return_type: "&str",
        receiver_families: &["str_or_string"],
        expected_ret_substring: "-> &str",
    },
    SpecRow {
        name: "trim_end",
        arity: 0,
        return_family: ReturnTypeFamily::StrRef,
        canonical_return_type: "&str",
        receiver_families: &["str_or_string"],
        expected_ret_substring: "-> &str",
    },
    SpecRow {
        name: "to_lowercase",
        arity: 0,
        return_family: ReturnTypeFamily::StringOwned,
        canonical_return_type: "alloc::string::String",
        receiver_families: &["str_or_string"],
        expected_ret_substring: "-> String",
    },
    SpecRow {
        name: "to_uppercase",
        arity: 0,
        return_family: ReturnTypeFamily::StringOwned,
        canonical_return_type: "alloc::string::String",
        receiver_families: &["str_or_string"],
        expected_ret_substring: "-> String",
    },
    SpecRow {
        name: "to_ascii_lowercase",
        arity: 0,
        return_family: ReturnTypeFamily::StringOwned,
        canonical_return_type: "alloc::string::String",
        receiver_families: &["str_or_string"],
        expected_ret_substring: "-> String",
    },
    SpecRow {
        name: "to_ascii_uppercase",
        arity: 0,
        return_family: ReturnTypeFamily::StringOwned,
        canonical_return_type: "alloc::string::String",
        receiver_families: &["str_or_string"],
        expected_ret_substring: "-> String",
    },
    SpecRow {
        name: "as_path",
        arity: 0,
        return_family: ReturnTypeFamily::PathRef,
        canonical_return_type: "&std::path::Path",
        receiver_families: &["path_buf"],
        expected_ret_substring: "-> &Path",
    },
    SpecRow {
        name: "to_path_buf",
        arity: 0,
        return_family: ReturnTypeFamily::PathBufOwned,
        canonical_return_type: "std::path::PathBuf",
        receiver_families: &["path"],
        expected_ret_substring: "-> PathBuf",
    },
    SpecRow {
        name: "as_os_str",
        arity: 0,
        return_family: ReturnTypeFamily::OsStrRef,
        canonical_return_type: "&std::ffi::OsStr",
        receiver_families: &["path", "path_buf", "os_string"],
        expected_ret_substring: "-> &OsStr",
    },
    SpecRow {
        name: "unsigned_abs",
        arity: 0,
        return_family: ReturnTypeFamily::UnsignedCounterpart,
        canonical_return_type: "Unsigned<Self>",
        receiver_families: &["signed_int"],
        expected_ret_substring: "-> u",
    },
    SpecRow {
        name: "cast_signed",
        arity: 0,
        return_family: ReturnTypeFamily::SignedCounterpart,
        canonical_return_type: "Signed<Self>",
        receiver_families: &["unsigned_int"],
        expected_ret_substring: "-> i",
    },
    SpecRow {
        name: "cast_unsigned",
        arity: 0,
        return_family: ReturnTypeFamily::UnsignedCounterpart,
        canonical_return_type: "Unsigned<Self>",
        receiver_families: &["signed_int"],
        expected_ret_substring: "-> u",
    },
    SpecRow {
        name: "saturating_add",
        arity: 1,
        return_family: ReturnTypeFamily::SameIntAsReceiver,
        canonical_return_type: "Self",
        receiver_families: &["any_int"],
        expected_ret_substring: "-> Self",
    },
    SpecRow {
        name: "saturating_sub",
        arity: 1,
        return_family: ReturnTypeFamily::SameIntAsReceiver,
        canonical_return_type: "Self",
        receiver_families: &["any_int"],
        expected_ret_substring: "-> Self",
    },
    SpecRow {
        name: "wrapping_add",
        arity: 1,
        return_family: ReturnTypeFamily::SameIntAsReceiver,
        canonical_return_type: "Self",
        receiver_families: &["any_int"],
        expected_ret_substring: "-> Self",
    },
    SpecRow {
        name: "wrapping_sub",
        arity: 1,
        return_family: ReturnTypeFamily::SameIntAsReceiver,
        canonical_return_type: "Self",
        receiver_families: &["any_int"],
        expected_ret_substring: "-> Self",
    },
    SpecRow {
        name: "round",
        arity: 0,
        return_family: ReturnTypeFamily::SameFloatAsReceiver,
        canonical_return_type: "Self",
        receiver_families: &["float"],
        expected_ret_substring: "-> f",
    },
    SpecRow {
        name: "floor",
        arity: 0,
        return_family: ReturnTypeFamily::SameFloatAsReceiver,
        canonical_return_type: "Self",
        receiver_families: &["float"],
        expected_ret_substring: "-> f",
    },
    SpecRow {
        name: "ceil",
        arity: 0,
        return_family: ReturnTypeFamily::SameFloatAsReceiver,
        canonical_return_type: "Self",
        receiver_families: &["float"],
        expected_ret_substring: "-> f",
    },
    SpecRow {
        name: "trunc",
        arity: 0,
        return_family: ReturnTypeFamily::SameFloatAsReceiver,
        canonical_return_type: "Self",
        receiver_families: &["float"],
        expected_ret_substring: "-> f",
    },
    SpecRow {
        name: "sqrt",
        arity: 0,
        return_family: ReturnTypeFamily::SameFloatAsReceiver,
        canonical_return_type: "Self",
        receiver_families: &["float"],
        expected_ret_substring: "-> f",
    },
    SpecRow {
        name: "addr",
        arity: 0,
        return_family: ReturnTypeFamily::Usize,
        canonical_return_type: "usize",
        receiver_families: &["raw_ptr"],
        expected_ret_substring: "-> usize",
    },
];

/// Builds `catalog/inventory/std-return-types.toml` and verifies every entry against `library/`.
pub fn build_verified_std_return_types(
    snapshot: &LibraryScanSnapshot,
    source_ref: &str,
) -> Result<StdReturnTypesFile, String> {
    let mut methods = Vec::new();
    for spec in CURATED_STD_METHODS {
        let suffix = format!("::{}", spec.name);
        let allows_raw_ptr = spec.receiver_families.contains(&"raw_ptr")
            || spec.receiver_families.contains(&"slice_or_vec");
        let mut verified_paths: Vec<String> = snapshot
            .items
            .iter()
            .filter(|it| {
                it.item_kind == ItemKind::AssocFn
                    && it.canonical_path.ends_with(&suffix)
                    && (allows_raw_ptr || !it.canonical_path.starts_with('*'))
                    && (it
                        .signature_at_item_stab
                        .contains(spec.expected_ret_substring)
                        || it.signature_at_item_stab.contains("-> Self")
                        || (spec.expected_ret_substring == "-> Self"
                            && (it.signature_at_item_stab.contains("-> u")
                                || it.signature_at_item_stab.contains("-> i"))))
            })
            .map(|it| it.canonical_path.clone())
            .collect();
        verified_paths.sort();
        verified_paths.dedup();
        if verified_paths.is_empty() {
            return Err(format!(
                "std-return-types verification failed: method `{}` ({}) not found in scanned library/",
                spec.name, spec.expected_ret_substring
            ));
        }
        if verified_paths.len() > 8 {
            verified_paths.truncate(8);
        }

        methods.push(StdMethodReturnEntry {
            name: spec.name.to_string(),
            arity: spec.arity,
            return_family: spec.return_family,
            canonical_return_type: spec.canonical_return_type.to_string(),
            receiver_families: spec
                .receiver_families
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            verified_paths,
        });
    }

    Ok(StdReturnTypesFile {
        schema_version: 1,
        source_ref: source_ref.to_string(),
        methods,
    })
}
