use cargo_modernize_core::inventory::{CrateTier, ItemKind, RustMinorVersion};
use ra_ap_syntax::{
    AstNode, SyntaxKind,
    ast::{self, HasGenericParams, HasName, HasVisibility},
};

pub(crate) const UINT_PRIMS: [&str; 6] = ["u8", "u16", "u32", "u64", "u128", "usize"];
pub(crate) const INT_PRIMS: [&str; 6] = ["i8", "i16", "i32", "i64", "i128", "isize"];
pub(crate) const FLOAT_PRIMS: [&str; 2] = ["f32", "f64"];

pub(crate) fn is_primitive_name(ty: &str) -> Option<&'static str> {
    let t = ty.trim();
    match t {
        "u8" | "u16" | "u32" | "u64" | "u128" | "usize" | "i8" | "i16" | "i32" | "i64" | "i128"
        | "isize" | "f32" | "f64" | "bool" | "char" | "str" => Some(match t {
            "u8" => "u8",
            "u16" => "u16",
            "u32" => "u32",
            "u64" => "u64",
            "u128" => "u128",
            "usize" => "usize",
            "i8" => "i8",
            "i16" => "i16",
            "i32" => "i32",
            "i64" => "i64",
            "i128" => "i128",
            "isize" => "isize",
            "f32" => "f32",
            "f64" => "f64",
            "bool" => "bool",
            "char" => "char",
            "str" => "str",
            _ => unreachable!(),
        }),
        "!" => Some("never"),
        "()" => Some("unit"),
        _ if t.starts_with("*const ") || t.starts_with("*mut ") => Some("pointer"),
        _ if t.starts_with('[') && t.ends_with(']') && !t.contains(';') => Some("slice"),
        _ if t.starts_with('[') && t.ends_with(']') && t.contains(';') => Some("array"),
        _ if t.starts_with('(') && t.ends_with(')') => Some("tuple"),
        _ if t.starts_with('&') => Some("reference"),
        _ => None,
    }
}

/// Normalizes internal `library/` type and bound syntax into clean stable Rust syntax:
/// - strips `[const]` and `~const` bound modifiers
/// - strips internal `Destruct` / `core::marker::Destruct` bounds
/// - rewrites `PointeeSized` / `MetaSized` -> `?Sized`
/// - rewrites `crate::` -> `<tier>::` and `alloc_crate::` -> `alloc::`
pub(crate) fn normalize_type_or_bounds(raw: &str, crate_tier: CrateTier) -> String {
    let collapsed = collapse_ws_outside_strings(raw);
    let mut s = collapsed
        .replace("crate::", &format!("{}::", crate_tier.as_str()))
        .replace("alloc_crate::", "alloc::")
        .replace("core::marker::PointeeSized", "?Sized")
        .replace("marker::PointeeSized", "?Sized")
        .replace("PointeeSized", "?Sized")
        .replace("core::marker::MetaSized", "?Sized")
        .replace("marker::MetaSized", "?Sized")
        .replace("MetaSized", "?Sized")
        .replace("[const] ", "")
        .replace("[const]", "")
        .replace("~const ", "")
        .replace("~const", "");

    // Clean `Destruct` bounds inside `<...>` and `where ...`.
    s = strip_destruct_bounds(&s);
    tidy_rust_spacing(&s)
}

fn strip_destruct_bounds(input: &str) -> String {
    let mut s = input
        .replace("core::marker::Destruct", "Destruct")
        .replace("marker::Destruct", "Destruct");

    // Remove `+ Destruct` or `Destruct +`
    loop {
        let next = s.replace("+ Destruct", "").replace("Destruct +", "");
        if next == s {
            break;
        }
        s = next;
    }

    // Remove bare `: Destruct` when followed by `,`, `>`, `{`, or end-of-string.
    for suffix in [",", ">", "{"] {
        let pat = format!(": Destruct{suffix}");
        while s.contains(&pat) {
            s = s.replace(&pat, suffix);
        }
        let pat_sp = format!(": Destruct {suffix}");
        while s.contains(&pat_sp) {
            s = s.replace(&pat_sp, suffix);
        }
    }
    if let Some(stripped) = s.trim_end().strip_suffix(": Destruct") {
        s = stripped.to_string();
    }
    s
}

pub(crate) fn normalize_generic_param_list(
    gp_list: Option<ast::GenericParamList>,
    crate_tier: CrateTier,
) -> String {
    let Some(gp_list) = gp_list else {
        return String::new();
    };
    let mut kept = Vec::new();
    for param in gp_list.generic_params() {
        let raw_txt = param.syntax().text().to_string();
        // Drop internal `#[unstable(...)]` generic parameters such as `A: Allocator = Global` prior to stabilization.
        if raw_txt.contains("#[unstable(") {
            continue;
        }
        let stripped = strip_outer_attrs_from_node(param.syntax());
        let cleaned = normalize_type_or_bounds(&stripped, crate_tier);
        let cleaned = cleaned.trim();
        if !cleaned.is_empty() {
            kept.push(cleaned.to_string());
        }
    }
    if kept.is_empty() {
        String::new()
    } else {
        format!("<{}>", kept.join(", "))
    }
}

pub(crate) fn normalize_where_clause(
    wc: Option<ast::WhereClause>,
    crate_tier: CrateTier,
) -> Option<String> {
    let wc = wc?;
    let mut preds = Vec::new();
    for pred in wc.predicates() {
        let stripped = strip_outer_attrs_from_node(pred.syntax());
        let cleaned = normalize_type_or_bounds(&stripped, crate_tier);
        let cleaned = cleaned.trim().trim_end_matches(',').trim();
        // If `T: [const] Destruct` collapsed to bare `T` without `:`, drop the empty predicate.
        if !cleaned.is_empty() && cleaned.contains(':') {
            preds.push(cleaned.to_string());
        }
    }
    if preds.is_empty() {
        None
    } else {
        Some(format!("where {}", preds.join(", ")))
    }
}

pub(crate) fn format_fn_signature(
    func: &ast::Fn,
    is_const_stable: bool,
    force_pub: bool,
    crate_tier: CrateTier,
) -> String {
    let mut parts = Vec::new();
    if force_pub || func.visibility().is_some() {
        parts.push("pub".to_string());
    }
    if is_const_stable && func.const_token().is_some() {
        parts.push("const".to_string());
    }
    if func.async_token().is_some() {
        parts.push("async".to_string());
    }
    if func.unsafe_token().is_some() {
        parts.push("unsafe".to_string());
    }
    if let Some(abi) = func.abi() {
        parts.push(collapse_ws_outside_strings(
            &abi.syntax().text().to_string(),
        ));
    }
    let name = func
        .name()
        .map(|n| n.text().to_string())
        .unwrap_or_default();
    let generics = normalize_generic_param_list(func.generic_param_list(), crate_tier);
    let params = func
        .param_list()
        .map(|pl| {
            let mut p_strs = Vec::new();
            if let Some(sp) = pl.self_param() {
                let s = strip_outer_attrs_from_node(sp.syntax());
                p_strs.push(normalize_type_or_bounds(&s, crate_tier));
            }
            for p in pl.params() {
                let s = strip_outer_attrs_from_node(p.syntax());
                p_strs.push(normalize_type_or_bounds(&s, crate_tier));
            }
            format!("({})", p_strs.join(", "))
        })
        .unwrap_or_else(|| "()".to_string());

    let mut head = format!("{} fn {name}{generics}{params}", parts.join(" "));
    head = head.trim_start().to_string();
    if let Some(ret) = func.ret_type() {
        let ret_s =
            normalize_type_or_bounds(&strip_outer_attrs_from_node(ret.syntax()), crate_tier);
        head.push(' ');
        head.push_str(&ret_s);
    }
    if let Some(wc) = normalize_where_clause(func.where_clause(), crate_tier) {
        head.push(' ');
        head.push_str(&wc);
    }
    tidy_rust_spacing(&head)
}

pub(crate) fn format_trait_impl_signature(
    imp: &ast::Impl,
    is_const_stable: bool,
    crate_tier: CrateTier,
) -> (String, Option<String>, String, Option<String>) {
    let generics = normalize_generic_param_list(imp.generic_param_list(), crate_tier);
    let trait_ref = imp
        .trait_()
        .map(|t| normalize_type_or_bounds(&strip_outer_attrs_from_node(t.syntax()), crate_tier));
    let self_ty = imp
        .self_ty()
        .map(|t| normalize_type_or_bounds(&strip_outer_attrs_from_node(t.syntax()), crate_tier))
        .unwrap_or_default();
    let where_bounds = normalize_where_clause(imp.where_clause(), crate_tier);

    let mut sig = String::new();
    if imp.unsafe_token().is_some() {
        sig.push_str("unsafe ");
    }
    if is_const_stable && imp.const_token().is_some() {
        sig.push_str("const ");
    }
    sig.push_str("impl");
    sig.push_str(&generics);
    sig.push(' ');
    if let Some(ref tr) = trait_ref {
        if imp.excl_token().is_some() {
            sig.push('!');
        }
        sig.push_str(tr);
        sig.push_str(" for ");
    }
    sig.push_str(&self_ty);
    if let Some(ref wc) = where_bounds {
        sig.push(' ');
        sig.push_str(wc);
    }
    (tidy_rust_spacing(&sig), trait_ref, self_ty, where_bounds)
}

/// Extracts a concise single-line function body (stripping outer/inner comments & attributes)
/// when the body has at most 15 non-comment lines and <= 500 chars.
pub(crate) fn extract_concise_fn_body(func: &ast::Fn) -> Option<(String, bool)> {
    let body = func.body()?;
    let raw = body.syntax().text().to_string();
    let non_comment_lines = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("//"))
        .count();
    if non_comment_lines > 15 {
        return None;
    }

    // Build token text without comments and without outer `{` `}`.
    let syn = body.syntax();
    let first = syn.first_token();
    let last = syn.last_token();
    let mut tokens_out = String::new();
    let mut stmt_semis = 0usize;
    for el in syn.descendants_with_tokens() {
        let Some(tok) = el.into_token() else {
            continue;
        };
        if Some(&tok) == first.as_ref() || Some(&tok) == last.as_ref() {
            continue;
        }
        if tok.kind() == SyntaxKind::COMMENT {
            continue;
        }
        if tok.kind() == SyntaxKind::SEMICOLON {
            stmt_semis += 1;
        }
        push_token_spaced(&mut tokens_out, tok.text());
    }
    let cleaned = tidy_rust_spacing(&collapse_ws_outside_strings(&tokens_out));
    if cleaned.is_empty() || cleaned.len() > 500 {
        return None;
    }
    let is_trivial = stmt_semis <= 2
        && !cleaned.contains("intrinsics::")
        && !cleaned.contains("llvm_")
        && !cleaned.contains("asm!(");
    Some((cleaned, is_trivial))
}

fn is_ident_or_lifetime_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'\''
}

fn push_token_spaced(out: &mut String, text: &str) {
    if let (Some(&prev), Some(&next)) = (out.as_bytes().last(), text.as_bytes().first())
        && ((is_ident_or_lifetime_byte(prev) && is_ident_or_lifetime_byte(next))
            || (prev == b':' && text != ":" && next == b':'))
    {
        out.push(' ');
    }
    out.push_str(text);
}

pub(crate) fn strip_outer_attrs_from_node(node: &ra_ap_syntax::SyntaxNode) -> String {
    let mut out = String::new();
    let mut skip_until: Option<ra_ap_syntax::TextSize> = None;
    for el in node.descendants_with_tokens() {
        let range = el.text_range();
        if let Some(end) = skip_until {
            if range.start() < end {
                continue;
            }
            skip_until = None;
        }
        match el {
            ra_ap_syntax::NodeOrToken::Node(n) if n.kind() == SyntaxKind::ATTR => {
                skip_until = Some(n.text_range().end());
            }
            ra_ap_syntax::NodeOrToken::Token(t) => {
                if t.kind() == SyntaxKind::COMMENT {
                    out.push(' ');
                } else {
                    push_token_spaced(&mut out, t.text());
                }
            }
            _ => {}
        }
    }
    out
}

pub(crate) fn collapse_ws_outside_strings(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_str = false;
    let mut in_char = false;
    let mut escape = false;
    let mut prev_ws = false;
    for ch in s.chars() {
        if escape {
            out.push(ch);
            escape = false;
            continue;
        }
        if (in_str || in_char) && ch == '\\' {
            out.push(ch);
            escape = true;
            continue;
        }
        if !in_char && ch == '"' {
            in_str = !in_str;
            out.push(ch);
            prev_ws = false;
            continue;
        }
        if !in_str && ch == '\'' {
            // Note: lifetime `'a` vs char `'x'` — collapsing whitespace inside char `' '` only matters for literal `' '`.
            in_char = false;
        }
        if !in_str && ch.is_whitespace() {
            if !prev_ws && !out.is_empty() {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    out.trim().to_string()
}

pub(crate) fn tidy_rust_spacing(s: &str) -> String {
    let mut out = s.trim().to_string();
    for (bad, good) in [
        (" <", "<"),
        ("< ", "<"),
        (" >", ">"),
        (" ,", ","),
        (" ;", ";"),
        ("( ", "("),
        (" )", ")"),
        ("[ ", "["),
        (" ]", "]"),
        (":: ", "::"),
        (" ::", "::"),
        ("& mut", "&mut"),
        ("* const", "*const"),
        ("* mut", "*mut"),
        ("  ", " "),
    ] {
        // Preserve ` -> ` and ` => ` and ` > ` comparisons!
        if bad == " >" {
            // Only tighten ` >` when not part of `->` or `=>` (neither has leading space anyway).
            continue;
        }
        while out.contains(bad) {
            out = out.replace(bad, good);
        }
    }
    out = out
        .replace("->", " -> ")
        .replace("  ->  ", " -> ")
        .replace("  ->", " -> ")
        .replace("->  ", "-> ");
    while out.contains("  ") {
        out = out.replace("  ", " ");
    }
    out.trim().to_string()
}

/// Builds a deterministic `https://doc.rust-lang.org/<ver>/...` URL for an item.
pub(crate) fn build_docs_url(
    ver: RustMinorVersion,
    crate_tier: CrateTier,
    item_kind: ItemKind,
    canonical_path: &str,
    trait_ref: Option<&str>,
    self_ty: Option<&str>,
    has_default_body: bool,
) -> Option<String> {
    let ver_tag = ver.full_tag();
    let doc_crate = match crate_tier {
        CrateTier::Core => "core",
        CrateTier::Alloc => "alloc",
        CrateTier::Std => "std",
        CrateTier::ProcMacro => "proc_macro",
    };

    if item_kind == ItemKind::TraitImpl
        || (item_kind == ItemKind::CratePromotion && trait_ref.is_some())
    {
        let tr = trait_ref?;
        let st = self_ty?;
        let enc_tr = urlencode_rustdoc_fragment(&strip_leading_crate_path(tr));
        let enc_st = urlencode_rustdoc_fragment(&strip_leading_crate_path(st));
        if let Some(prim) = is_primitive_name(st) {
            return Some(format!(
                "https://doc.rust-lang.org/{ver_tag}/std/primitive.{prim}.html#impl-{enc_tr}-for-{enc_st}"
            ));
        }
        if let Some((mod_url, kind_prefix, type_name)) = split_nominal_type_for_url(st, doc_crate) {
            return Some(format!(
                "https://doc.rust-lang.org/{ver_tag}/{mod_url}/{kind_prefix}.{type_name}.html#impl-{enc_tr}-for-{enc_st}"
            ));
        }
        return None;
    }

    // Inherent method or associated constant on primitive or nominal type.
    if matches!(item_kind, ItemKind::AssocFn | ItemKind::AssocConst) {
        let (owner, member) = canonical_path.rsplit_once("::")?;
        let frag_kind = if item_kind == ItemKind::AssocConst {
            "associatedconstant"
        } else if !has_default_body {
            "tymethod"
        } else {
            "method"
        };
        if let Some(prim) = is_primitive_name(owner) {
            return Some(format!(
                "https://doc.rust-lang.org/{ver_tag}/std/primitive.{prim}.html#{frag_kind}.{member}"
            ));
        }
        if let Some((mod_url, kind_prefix, type_name)) =
            split_nominal_type_for_url(owner, doc_crate)
        {
            return Some(format!(
                "https://doc.rust-lang.org/{ver_tag}/{mod_url}/{kind_prefix}.{type_name}.html#{frag_kind}.{member}"
            ));
        }
    }

    let prefix = match item_kind {
        ItemKind::Fn => "fn",
        ItemKind::Struct | ItemKind::CratePromotion if !canonical_path.ends_with("Error") => {
            "struct"
        }
        ItemKind::CratePromotion => "trait",
        ItemKind::Enum => "enum",
        ItemKind::Union => "union",
        ItemKind::Trait => "trait",
        ItemKind::TypeAlias => "type",
        ItemKind::Const | ItemKind::Static => "constant",
        ItemKind::Macro => "macro",
        _ => return None,
    };
    let (mod_path, name) = canonical_path.rsplit_once("::")?;
    let base_name = name.split('<').next().unwrap_or(name);
    let mod_slash = mod_path.replace("::", "/");
    Some(format!(
        "https://doc.rust-lang.org/{ver_tag}/{mod_slash}/{prefix}.{base_name}.html"
    ))
}

fn strip_leading_crate_path(s: &str) -> String {
    if let Some((head, gen_tail)) = s.split_once('<') {
        let short_head = head.rsplit("::").next().unwrap_or(head);
        return format!("{short_head}<{gen_tail}");
    }
    if let Some((_, tail)) = s.rsplit_once("::") {
        return tail.to_string();
    }
    s.to_string()
}

fn split_nominal_type_for_url<'a>(
    owner: &'a str,
    default_crate: &'a str,
) -> Option<(String, &'static str, &'a str)> {
    let base = owner.split('<').next().unwrap_or(owner).trim();
    if let Some((mod_part, type_name)) = base.rsplit_once("::") {
        let kind_prefix = guess_nominal_kind(type_name);
        return Some((mod_part.replace("::", "/"), kind_prefix, type_name));
    }
    // Well-known prelude types
    let (mod_url, kind_prefix) = match base {
        "Option" => (format!("{default_crate}/option"), "enum"),
        "Result" => (format!("{default_crate}/result"), "enum"),
        "Vec" => ("alloc/vec".to_string(), "struct"),
        "String" => ("alloc/string".to_string(), "struct"),
        "Box" => ("alloc/boxed".to_string(), "struct"),
        "Cow" => ("alloc/borrow".to_string(), "enum"),
        "NonZero" => ("core/num".to_string(), "struct"),
        _ => return None,
    };
    Some((mod_url, kind_prefix, base))
}

fn guess_nominal_kind(name: &str) -> &'static str {
    match name {
        "Option" | "Result" | "Cow" | "Ordering" | "ControlFlow" | "IpAddr" | "SeekFrom"
        | "Entry" | "Bound" | "Poll" => "enum",
        "Error"
        | "Iterator"
        | "DoubleEndedIterator"
        | "From"
        | "TryFrom"
        | "Into"
        | "AsRef"
        | "AsMut"
        | "Read"
        | "Write"
        | "Seek"
        | "BufRead"
        | "IsTerminal"
        | "Allocator"
        | "BuildHasher"
        | "Hasher" => "trait",
        _ => "struct",
    }
}

fn urlencode_rustdoc_fragment(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '<' => out.push_str("%3C"),
            '>' => out.push_str("%3E"),
            '[' => out.push_str("%5B"),
            ']' => out.push_str("%5D"),
            '&' => out.push_str("%26"),
            ' ' => out.push('+'),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ra_ap_syntax::{Edition, SourceFile};

    #[test]
    fn normalizes_bool_ok_or_and_strips_const_destruct() {
        let code = r#"
impl bool {
    pub const fn ok_or<E: [const] Destruct>(self, err: E) -> Result<(), E> {
        if self { Ok(()) } else { Err(err) }
    }
    pub const fn ok_or_else<E, F: [const] FnOnce() -> E + [const] Destruct>(self, f: F) -> Result<(), E> {
        if self { Ok(()) } else { Err(f()) }
    }
}
"#;
        let parsed = SourceFile::parse(code, Edition::Edition2024);
        let fns: Vec<ast::Fn> = parsed
            .tree()
            .syntax()
            .descendants()
            .filter_map(ast::Fn::cast)
            .collect();
        assert_eq!(
            format_fn_signature(&fns[0], false, true, CrateTier::Core),
            "pub fn ok_or<E>(self, err: E) -> Result<(), E>"
        );
        assert_eq!(
            format_fn_signature(&fns[1], false, true, CrateTier::Core),
            "pub fn ok_or_else<E, F: FnOnce() -> E>(self, f: F) -> Result<(), E>"
        );
        assert_eq!(
            extract_concise_fn_body(&fns[0]),
            Some(("if self { Ok(()) } else { Err(err) }".to_string(), true))
        );
    }

    #[test]
    fn normalizes_pointee_sized_in_transmute_copy() {
        let code = r#"
pub const unsafe fn transmute_copy<Src: PointeeSized, Dst>(src: &Src) -> Dst {
    unsafe { crate::ptr::read(src as *const Src as *const Dst) }
}
"#;
        let parsed = SourceFile::parse(code, Edition::Edition2024);
        let func = parsed
            .tree()
            .syntax()
            .descendants()
            .find_map(ast::Fn::cast)
            .unwrap();
        assert_eq!(
            format_fn_signature(&func, true, true, CrateTier::Core),
            "pub const unsafe fn transmute_copy<Src: ?Sized, Dst>(src: &Src) -> Dst"
        );
    }
}
