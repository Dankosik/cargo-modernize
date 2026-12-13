//! Checked single-pass constant integer expression evaluator across fixed and pointer widths.

use crate::syntax_adapter::{
    AstNode, ParsedIntLiteral, SyntaxKind, SyntaxNode, ast, is_noise_kind, parse_int_literal_node,
    strip_plain_parens,
};

const MAX_CONST_EVAL_DEPTH: usize = 64;
const MAX_CONST_EVAL_NODES: usize = 1024;

/// Target primitive integer type for exact Rust checked constant-expression evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConstIntTy {
    U8,
    U16,
    U32,
    U64,
    U128,
    Usize,
    I8,
    I16,
    I32,
    I64,
    I128,
    Isize,
}

impl ConstIntTy {
    pub(crate) const fn prim_name(self) -> &'static str {
        match self {
            Self::U8 => "u8",
            Self::U16 => "u16",
            Self::U32 => "u32",
            Self::U64 => "u64",
            Self::U128 => "u128",
            Self::Usize => "usize",
            Self::I8 => "i8",
            Self::I16 => "i16",
            Self::I32 => "i32",
            Self::I64 => "i64",
            Self::I128 => "i128",
            Self::Isize => "isize",
        }
    }

    pub(crate) fn from_suffix(s: &str) -> Option<Self> {
        match s {
            "u8" => Some(Self::U8),
            "u16" => Some(Self::U16),
            "u32" => Some(Self::U32),
            "u64" => Some(Self::U64),
            "u128" => Some(Self::U128),
            "usize" => Some(Self::Usize),
            "i8" => Some(Self::I8),
            "i16" => Some(Self::I16),
            "i32" => Some(Self::I32),
            "i64" => Some(Self::I64),
            "i128" => Some(Self::I128),
            "isize" => Some(Self::Isize),
            _ => None,
        }
    }

    const fn eval_width(self) -> EvalWidth {
        match self {
            Self::U8 => EvalWidth::Fixed(FixedIntWidth::U8),
            Self::U16 => EvalWidth::Fixed(FixedIntWidth::U16),
            Self::U32 => EvalWidth::Fixed(FixedIntWidth::U32),
            Self::U64 => EvalWidth::Fixed(FixedIntWidth::U64),
            Self::U128 => EvalWidth::Fixed(FixedIntWidth::U128),
            Self::I8 => EvalWidth::Fixed(FixedIntWidth::I8),
            Self::I16 => EvalWidth::Fixed(FixedIntWidth::I16),
            Self::I32 => EvalWidth::Fixed(FixedIntWidth::I32),
            Self::I64 => EvalWidth::Fixed(FixedIntWidth::I64),
            Self::I128 => EvalWidth::Fixed(FixedIntWidth::I128),
            Self::Usize => EvalWidth::PtrWidth {
                w64: FixedIntWidth::U64,
                w32: FixedIntWidth::U32,
                w16: FixedIntWidth::U16,
            },
            Self::Isize => EvalWidth::PtrWidth {
                w64: FixedIntWidth::I64,
                w32: FixedIntWidth::I32,
                w16: FixedIntWidth::I16,
            },
        }
    }
}

/// Evaluated constant integer value at a specific Rust primitive width.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConstIntVal {
    Unsigned(u128),
    Signed(i128),
}

impl ConstIntVal {
    pub(crate) const fn is_zero(self) -> bool {
        match self {
            Self::Unsigned(v) => v == 0,
            Self::Signed(v) => v == 0,
        }
    }

    pub(crate) const fn as_u128(self) -> Option<u128> {
        match self {
            Self::Unsigned(v) => Some(v),
            Self::Signed(v) if v >= 0 => Some(v as u128),
            Self::Signed(_) => None,
        }
    }
}

/// Explicit type suffix carried by a constant integer expression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IntSuffix {
    Unsuffixed,
    Explicit(ConstIntTy),
}

impl IntSuffix {
    #[inline]
    pub(crate) const fn as_deref(&self) -> Option<&'static str> {
        match self {
            Self::Unsuffixed => None,
            Self::Explicit(ty) => Some(ty.prim_name()),
        }
    }

    fn merge(self, other: Self) -> Option<Self> {
        match (self, other) {
            (Self::Explicit(a), Self::Explicit(b)) if a == b => Some(Self::Explicit(a)),
            (Self::Explicit(_), Self::Explicit(_)) => None,
            (Self::Explicit(x), Self::Unsuffixed) | (Self::Unsuffixed, Self::Explicit(x)) => {
                Some(Self::Explicit(x))
            }
            (Self::Unsuffixed, Self::Unsuffixed) => Some(Self::Unsuffixed),
        }
    }
}

/// Result of target-typed constant integer evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TypedConstInt {
    pub value: ConstIntVal,
    pub suffix: IntSuffix,
    /// True when `usize`/`isize` expressions evaluate identically across 16-, 32-, and 64-bit
    /// pointer widths (always `true` for fixed-width primitive types).
    pub portable_ptr_width: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FixedIntWidth {
    U8,
    U16,
    U32,
    U64,
    U128,
    I8,
    I16,
    I32,
    I64,
    I128,
}

impl FixedIntWidth {
    const fn is_unsigned(self) -> bool {
        matches!(
            self,
            Self::U8 | Self::U16 | Self::U32 | Self::U64 | Self::U128
        )
    }

    fn fit_literal(self, parsed: &ParsedIntLiteral) -> Option<ConstIntVal> {
        if self.is_unsigned() {
            if parsed.is_negative {
                return None;
            }
            self.fit_unsigned(parsed.unsigned?)
        } else {
            self.fit_signed(parsed.signed?)
        }
    }

    fn fit_unsigned(self, v: u128) -> Option<ConstIntVal> {
        match self {
            Self::U8 => u8::try_from(v)
                .ok()
                .map(|x| ConstIntVal::Unsigned(u128::from(x))),
            Self::U16 => u16::try_from(v)
                .ok()
                .map(|x| ConstIntVal::Unsigned(u128::from(x))),
            Self::U32 => u32::try_from(v)
                .ok()
                .map(|x| ConstIntVal::Unsigned(u128::from(x))),
            Self::U64 => u64::try_from(v)
                .ok()
                .map(|x| ConstIntVal::Unsigned(u128::from(x))),
            Self::U128 => Some(ConstIntVal::Unsigned(v)),
            Self::I8 | Self::I16 | Self::I32 | Self::I64 | Self::I128 => None,
        }
    }

    fn fit_signed(self, v: i128) -> Option<ConstIntVal> {
        match self {
            Self::I8 => i8::try_from(v)
                .ok()
                .map(|x| ConstIntVal::Signed(i128::from(x))),
            Self::I16 => i16::try_from(v)
                .ok()
                .map(|x| ConstIntVal::Signed(i128::from(x))),
            Self::I32 => i32::try_from(v)
                .ok()
                .map(|x| ConstIntVal::Signed(i128::from(x))),
            Self::I64 => i64::try_from(v)
                .ok()
                .map(|x| ConstIntVal::Signed(i128::from(x))),
            Self::I128 => Some(ConstIntVal::Signed(v)),
            Self::U8 | Self::U16 | Self::U32 | Self::U64 | Self::U128 => None,
        }
    }

    fn checked_neg(self, v: ConstIntVal) -> Option<ConstIntVal> {
        let ConstIntVal::Signed(x) = v else {
            return None;
        };
        match self {
            Self::I8 => (x as i8)
                .checked_neg()
                .map(|r| ConstIntVal::Signed(i128::from(r))),
            Self::I16 => (x as i16)
                .checked_neg()
                .map(|r| ConstIntVal::Signed(i128::from(r))),
            Self::I32 => (x as i32)
                .checked_neg()
                .map(|r| ConstIntVal::Signed(i128::from(r))),
            Self::I64 => (x as i64)
                .checked_neg()
                .map(|r| ConstIntVal::Signed(i128::from(r))),
            Self::I128 => x.checked_neg().map(ConstIntVal::Signed),
            Self::U8 | Self::U16 | Self::U32 | Self::U64 | Self::U128 => None,
        }
    }

    fn eval_bin(self, op: SyntaxKind, l: ConstIntVal, r: ConstIntVal) -> Option<ConstIntVal> {
        macro_rules! eval_op {
            ($ty:ty, $variant:ident, $wide:ty, $l:expr, $r:expr) => {{
                let a = $l as $ty;
                let b = $r as $ty;
                let res: $ty = match op {
                    SyntaxKind::PLUS => a.checked_add(b)?,
                    SyntaxKind::MINUS => a.checked_sub(b)?,
                    SyntaxKind::STAR => a.checked_mul(b)?,
                    SyntaxKind::SLASH => a.checked_div(b)?,
                    SyntaxKind::PERCENT => a.checked_rem(b)?,
                    SyntaxKind::AMP => a & b,
                    SyntaxKind::PIPE => a | b,
                    SyntaxKind::CARET => a ^ b,
                    _ => return None,
                };
                Some(ConstIntVal::$variant(res as $wide))
            }};
        }
        match (self, l, r) {
            (Self::U8, ConstIntVal::Unsigned(a), ConstIntVal::Unsigned(b)) => {
                eval_op!(u8, Unsigned, u128, a, b)
            }
            (Self::U16, ConstIntVal::Unsigned(a), ConstIntVal::Unsigned(b)) => {
                eval_op!(u16, Unsigned, u128, a, b)
            }
            (Self::U32, ConstIntVal::Unsigned(a), ConstIntVal::Unsigned(b)) => {
                eval_op!(u32, Unsigned, u128, a, b)
            }
            (Self::U64, ConstIntVal::Unsigned(a), ConstIntVal::Unsigned(b)) => {
                eval_op!(u64, Unsigned, u128, a, b)
            }
            (Self::U128, ConstIntVal::Unsigned(a), ConstIntVal::Unsigned(b)) => {
                eval_op!(u128, Unsigned, u128, a, b)
            }
            (Self::I8, ConstIntVal::Signed(a), ConstIntVal::Signed(b)) => {
                eval_op!(i8, Signed, i128, a, b)
            }
            (Self::I16, ConstIntVal::Signed(a), ConstIntVal::Signed(b)) => {
                eval_op!(i16, Signed, i128, a, b)
            }
            (Self::I32, ConstIntVal::Signed(a), ConstIntVal::Signed(b)) => {
                eval_op!(i32, Signed, i128, a, b)
            }
            (Self::I64, ConstIntVal::Signed(a), ConstIntVal::Signed(b)) => {
                eval_op!(i64, Signed, i128, a, b)
            }
            (Self::I128, ConstIntVal::Signed(a), ConstIntVal::Signed(b)) => {
                eval_op!(i128, Signed, i128, a, b)
            }
            _ => None,
        }
    }

    fn eval_shift(self, op: SyntaxKind, l: ConstIntVal, shift: u32) -> Option<ConstIntVal> {
        macro_rules! shift_op {
            ($ty:ty, $variant:ident, $wide:ty, $l:expr) => {{
                let a = $l as $ty;
                let res: $ty = match op {
                    SyntaxKind::SHL => a.checked_shl(shift)?,
                    SyntaxKind::SHR => a.checked_shr(shift)?,
                    _ => return None,
                };
                Some(ConstIntVal::$variant(res as $wide))
            }};
        }
        match (self, l) {
            (Self::U8, ConstIntVal::Unsigned(a)) => shift_op!(u8, Unsigned, u128, a),
            (Self::U16, ConstIntVal::Unsigned(a)) => shift_op!(u16, Unsigned, u128, a),
            (Self::U32, ConstIntVal::Unsigned(a)) => shift_op!(u32, Unsigned, u128, a),
            (Self::U64, ConstIntVal::Unsigned(a)) => shift_op!(u64, Unsigned, u128, a),
            (Self::U128, ConstIntVal::Unsigned(a)) => shift_op!(u128, Unsigned, u128, a),
            (Self::I8, ConstIntVal::Signed(a)) => shift_op!(i8, Signed, i128, a),
            (Self::I16, ConstIntVal::Signed(a)) => shift_op!(i16, Signed, i128, a),
            (Self::I32, ConstIntVal::Signed(a)) => shift_op!(i32, Signed, i128, a),
            (Self::I64, ConstIntVal::Signed(a)) => shift_op!(i64, Signed, i128, a),
            (Self::I128, ConstIntVal::Signed(a)) => shift_op!(i128, Signed, i128, a),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EvalWidth {
    Fixed(FixedIntWidth),
    PtrWidth {
        w64: FixedIntWidth,
        w32: FixedIntWidth,
        w16: FixedIntWidth,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EvalValue {
    Fixed(ConstIntVal),
    PtrWidth {
        v64: ConstIntVal,
        v32: Option<ConstIntVal>,
        v16: Option<ConstIntVal>,
    },
}

impl EvalValue {
    fn into_typed(self, suffix: IntSuffix) -> TypedConstInt {
        match self {
            Self::Fixed(value) => TypedConstInt {
                value,
                suffix,
                portable_ptr_width: true,
            },
            Self::PtrWidth { v64, v32, v16 } => TypedConstInt {
                value: v64,
                suffix,
                portable_ptr_width: v32 == Some(v64) && v16 == Some(v64),
            },
        }
    }
}

impl EvalWidth {
    const fn is_unsigned(self) -> bool {
        match self {
            Self::Fixed(w) => w.is_unsigned(),
            Self::PtrWidth { w64, .. } => w64.is_unsigned(),
        }
    }

    fn fit_literal(self, parsed: &ParsedIntLiteral) -> Option<EvalValue> {
        match self {
            Self::Fixed(w) => w.fit_literal(parsed).map(EvalValue::Fixed),
            Self::PtrWidth { w64, w32, w16 } => {
                let v64 = w64.fit_literal(parsed)?;
                let v32 = w32.fit_literal(parsed);
                let v16 = w16.fit_literal(parsed);
                Some(EvalValue::PtrWidth { v64, v32, v16 })
            }
        }
    }

    fn checked_neg(self, val: EvalValue) -> Option<EvalValue> {
        match (self, val) {
            (Self::Fixed(w), EvalValue::Fixed(v)) => w.checked_neg(v).map(EvalValue::Fixed),
            (Self::PtrWidth { w64, w32, w16 }, EvalValue::PtrWidth { v64, v32, v16 }) => {
                Some(EvalValue::PtrWidth {
                    v64: w64.checked_neg(v64)?,
                    v32: v32.and_then(|v| w32.checked_neg(v)),
                    v16: v16.and_then(|v| w16.checked_neg(v)),
                })
            }
            (Self::Fixed(_), EvalValue::PtrWidth { .. })
            | (Self::PtrWidth { .. }, EvalValue::Fixed(_)) => None,
        }
    }

    fn eval_bin(self, op: SyntaxKind, lhs: EvalValue, rhs: EvalValue) -> Option<EvalValue> {
        match (self, lhs, rhs) {
            (Self::Fixed(w), EvalValue::Fixed(l), EvalValue::Fixed(r)) => {
                w.eval_bin(op, l, r).map(EvalValue::Fixed)
            }
            (
                Self::PtrWidth { w64, w32, w16 },
                EvalValue::PtrWidth {
                    v64: l64,
                    v32: l32,
                    v16: l16,
                },
                EvalValue::PtrWidth {
                    v64: r64,
                    v32: r32,
                    v16: r16,
                },
            ) => Some(EvalValue::PtrWidth {
                v64: w64.eval_bin(op, l64, r64)?,
                v32: l32.zip(r32).and_then(|(a, b)| w32.eval_bin(op, a, b)),
                v16: l16.zip(r16).and_then(|(a, b)| w16.eval_bin(op, a, b)),
            }),
            _ => None,
        }
    }

    fn eval_shift(self, op: SyntaxKind, lhs: EvalValue, shift: u32) -> Option<EvalValue> {
        match (self, lhs) {
            (Self::Fixed(w), EvalValue::Fixed(l)) => {
                w.eval_shift(op, l, shift).map(EvalValue::Fixed)
            }
            (Self::PtrWidth { w64, w32, w16 }, EvalValue::PtrWidth { v64, v32, v16 }) => {
                Some(EvalValue::PtrWidth {
                    v64: w64.eval_shift(op, v64, shift)?,
                    v32: v32.and_then(|v| w32.eval_shift(op, v, shift)),
                    v16: v16.and_then(|v| w16.eval_shift(op, v, shift)),
                })
            }
            (Self::Fixed(_), EvalValue::PtrWidth { .. })
            | (Self::PtrWidth { .. }, EvalValue::Fixed(_)) => None,
        }
    }
}

struct EvalBudget {
    remaining_nodes: usize,
}

impl EvalBudget {
    const fn new() -> Self {
        Self {
            remaining_nodes: MAX_CONST_EVAL_NODES,
        }
    }

    const fn consume_node(&mut self) -> bool {
        if self.remaining_nodes == 0 {
            return false;
        }
        self.remaining_nodes -= 1;
        true
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SuffixCollectError {
    UnsupportedExpr,
    UnknownSuffix,
    ConflictingSuffix,
    BudgetExceeded,
}

/// Evaluates a constant integer AST expression (`100`, `60 * 5`, `1 << 4_u8`, etc.) using exact
/// checked Rust arithmetic for `ty`, rejecting any intermediate overflow/underflow/shift-overflow,
/// excessive depth/node budget, or mismatched integer suffixes.
pub(crate) fn eval_const_int_typed(node: &SyntaxNode, ty: ConstIntTy) -> Option<TypedConstInt> {
    let mut budget = EvalBudget::new();
    eval_const_int_with_budget(node, ty, 0, &mut budget)
}

fn eval_const_int_with_budget(
    node: &SyntaxNode,
    ty: ConstIntTy,
    depth: usize,
    budget: &mut EvalBudget,
) -> Option<TypedConstInt> {
    let width = ty.eval_width();
    let (val, suffix) = eval_node(node, width, ty, depth, budget)?;
    Some(val.into_typed(suffix))
}

fn eval_node(
    node: &SyntaxNode,
    width: EvalWidth,
    expected_ty: ConstIntTy,
    depth: usize,
    budget: &mut EvalBudget,
) -> Option<(EvalValue, IntSuffix)> {
    if depth > MAX_CONST_EVAL_DEPTH || !budget.consume_node() {
        return None;
    }
    let n = strip_plain_parens(node);
    if let Some(p) = parse_int_literal_node(&n) {
        let suffix = match p.suffix.as_deref() {
            None => IntSuffix::Unsuffixed,
            Some(suf) => {
                if suf != expected_ty.prim_name() {
                    return None;
                }
                IntSuffix::Explicit(expected_ty)
            }
        };
        let val = width.fit_literal(&p)?;
        return Some((val, suffix));
    }
    match n.kind() {
        SyntaxKind::PREFIX_EXPR => {
            let op = n
                .children_with_tokens()
                .filter_map(|e| e.into_token())
                .find(|t| !is_noise_kind(t.kind()))?;
            if op.kind() != SyntaxKind::MINUS || width.is_unsigned() {
                return None;
            }
            let (v, s) = eval_node(&n.last_child()?, width, expected_ty, depth + 1, budget)?;
            Some((width.checked_neg(v)?, s))
        }
        SyntaxKind::BIN_EXPR => {
            let mut kids = n.children().filter(|c| ast::Expr::can_cast(c.kind()));
            let lhs = kids.next()?;
            let rhs = kids.next()?;
            if kids.next().is_some() {
                return None;
            }
            let op = n
                .children_with_tokens()
                .filter_map(|e| e.into_token())
                .find(|t| !is_noise_kind(t.kind()))?;
            if matches!(op.kind(), SyntaxKind::SHL | SyntaxKind::SHR) {
                let (l, ls) = eval_node(&lhs, width, expected_ty, depth + 1, budget)?;
                let shift = eval_shift_rhs(&rhs, depth + 1, budget)?;
                return Some((width.eval_shift(op.kind(), l, shift)?, ls));
            }
            let (l, ls) = eval_node(&lhs, width, expected_ty, depth + 1, budget)?;
            let (r, rs) = eval_node(&rhs, width, expected_ty, depth + 1, budget)?;
            let suffix = ls.merge(rs)?;
            Some((width.eval_bin(op.kind(), l, r)?, suffix))
        }
        _ => None,
    }
}

fn eval_shift_rhs(rhs: &SyntaxNode, depth: usize, budget: &mut EvalBudget) -> Option<u32> {
    let mut inferred: Option<ConstIntTy> = None;
    collect_expr_int_suffix(rhs, depth, budget, &mut inferred).ok()?;
    let rhs_ty = inferred.unwrap_or(ConstIntTy::I32);
    let eval = eval_const_int_with_budget(rhs, rhs_ty, depth, budget)?;
    if !eval.portable_ptr_width {
        return None;
    }
    u32::try_from(eval.value.as_u128()?).ok()
}

fn collect_expr_int_suffix(
    node: &SyntaxNode,
    depth: usize,
    budget: &mut EvalBudget,
    acc: &mut Option<ConstIntTy>,
) -> Result<(), SuffixCollectError> {
    if depth > MAX_CONST_EVAL_DEPTH || !budget.consume_node() {
        return Err(SuffixCollectError::BudgetExceeded);
    }
    let n = strip_plain_parens(node);
    if let Some(p) = parse_int_literal_node(&n) {
        if let Some(ref suf) = p.suffix {
            let ty = ConstIntTy::from_suffix(suf).ok_or(SuffixCollectError::UnknownSuffix)?;
            if let Some(prev) = *acc {
                if prev != ty {
                    return Err(SuffixCollectError::ConflictingSuffix);
                }
            } else {
                *acc = Some(ty);
            }
        }
        return Ok(());
    }
    match n.kind() {
        SyntaxKind::PREFIX_EXPR => {
            let inner = n.last_child().ok_or(SuffixCollectError::UnsupportedExpr)?;
            collect_expr_int_suffix(&inner, depth + 1, budget, acc)
        }
        SyntaxKind::BIN_EXPR => {
            let mut kids = n.children().filter(|c| ast::Expr::can_cast(c.kind()));
            let lhs = kids.next().ok_or(SuffixCollectError::UnsupportedExpr)?;
            let rhs = kids.next().ok_or(SuffixCollectError::UnsupportedExpr)?;
            if kids.next().is_some() {
                return Err(SuffixCollectError::UnsupportedExpr);
            }
            let op = n
                .children_with_tokens()
                .filter_map(|e| e.into_token())
                .find(|t| !is_noise_kind(t.kind()))
                .ok_or(SuffixCollectError::UnsupportedExpr)?;
            collect_expr_int_suffix(&lhs, depth + 1, budget, acc)?;
            if !matches!(op.kind(), SyntaxKind::SHL | SyntaxKind::SHR) {
                collect_expr_int_suffix(&rhs, depth + 1, budget, acc)?;
            }
            Ok(())
        }
        _ => Err(SuffixCollectError::UnsupportedExpr),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syntax_adapter::{FragmentEntryPoint, RustEdition, parse_snippet};
    use std::time::{Duration, Instant};

    fn build_nested_shift_expr(head: &str, inner_lhs: &str, leaf: &str, depth: usize) -> String {
        let mut src = String::from(head);
        for _ in 1..depth {
            src.push_str(" << (");
            src.push_str(inner_lhs);
        }
        src.push_str(" << ");
        src.push_str(leaf);
        for _ in 1..depth {
            src.push(')');
        }
        src
    }

    #[test]
    fn eval_const_int_typed_checked_arithmetic_and_shift_semantics() {
        let ed = RustEdition::Edition2024;
        let e1 = parse_snippet("60 * 5", FragmentEntryPoint::Expr, ed).expect("parse e1");
        assert_eq!(
            eval_const_int_typed(&e1, ConstIntTy::U64),
            Some(TypedConstInt {
                value: ConstIntVal::Unsigned(300),
                suffix: IntSuffix::Unsuffixed,
                portable_ptr_width: true,
            })
        );
        let e2 = parse_snippet("3600_u64 * 2", FragmentEntryPoint::Expr, ed).expect("parse e2");
        assert_eq!(
            eval_const_int_typed(&e2, ConstIntTy::U64),
            Some(TypedConstInt {
                value: ConstIntVal::Unsigned(7200),
                suffix: IntSuffix::Explicit(ConstIntTy::U64),
                portable_ptr_width: true,
            })
        );
        let div0 = parse_snippet("10 / 0", FragmentEntryPoint::Expr, ed).expect("parse div0");
        assert_eq!(eval_const_int_typed(&div0, ConstIntTy::U64), None);

        for (src, ty) in [
            ("200_u8 + 100_u8 - 250_u8", ConstIntTy::U8),
            ("1 - 2 + 5", ConstIntTy::U32),
            ("(1 << 8) - 255", ConstIntTy::U8),
            ("10 - 20 + 70", ConstIntTy::U64),
            ("-(-128_i8)", ConstIntTy::I8),
            ("-128_i8 / -1_i8", ConstIntTy::I8),
            ("-0", ConstIntTy::U32),
            ("1_u8 + 1_u16", ConstIntTy::U8),
            ("-(128_i8)", ConstIntTy::I8),
            ("1 << ((1_usize << 32) >> 31)", ConstIntTy::U32),
        ] {
            let expr = parse_snippet(src, FragmentEntryPoint::Expr, ed).expect("parse expr");
            assert_eq!(
                eval_const_int_typed(&expr, ty),
                None,
                "expected overflow/invalid rejection for `{src}` as {ty:?}"
            );
        }

        let min_i8 =
            parse_snippet("(-128_i8)", FragmentEntryPoint::Expr, ed).expect("parse min_i8");
        assert_eq!(
            eval_const_int_typed(&min_i8, ConstIntTy::I8).map(|r| r.value),
            Some(ConstIntVal::Signed(-128))
        );
        let neg_paren_i8 =
            parse_snippet("-(10_i8)", FragmentEntryPoint::Expr, ed).expect("parse neg_paren_i8");
        assert_eq!(
            eval_const_int_typed(&neg_paren_i8, ConstIntTy::I8).map(|r| r.value),
            Some(ConstIntVal::Signed(-10))
        );

        let shift_u8 =
            parse_snippet("60 << 2_u8", FragmentEntryPoint::Expr, ed).expect("parse shift_u8");
        assert_eq!(
            eval_const_int_typed(&shift_u8, ConstIntTy::U64),
            Some(TypedConstInt {
                value: ConstIntVal::Unsigned(240),
                suffix: IntSuffix::Unsuffixed,
                portable_ptr_width: true,
            })
        );

        let shl_wrap_u64 =
            parse_snippet("3600 << 60", FragmentEntryPoint::Expr, ed).expect("parse shl_wrap_u64");
        assert_eq!(
            eval_const_int_typed(&shl_wrap_u64, ConstIntTy::U64).map(|r| r.value),
            Some(ConstIntVal::Unsigned(0))
        );
        let shl_wrap_u8 =
            parse_snippet("2_u8 << 7", FragmentEntryPoint::Expr, ed).expect("parse shl_wrap_u8");
        assert_eq!(
            eval_const_int_typed(&shl_wrap_u8, ConstIntTy::U8).map(|r| r.value),
            Some(ConstIntVal::Unsigned(0))
        );

        let wide_usize =
            parse_snippet("1 << 32", FragmentEntryPoint::Expr, ed).expect("parse wide_usize");
        assert_eq!(
            eval_const_int_typed(&wide_usize, ConstIntTy::Usize),
            Some(TypedConstInt {
                value: ConstIntVal::Unsigned(1u128 << 32),
                suffix: IntSuffix::Unsuffixed,
                portable_ptr_width: false,
            })
        );
        let inter_u16_overflow =
            parse_snippet("(1_usize << 16) >> 16", FragmentEntryPoint::Expr, ed)
                .expect("parse inter_u16_overflow");
        assert_eq!(
            eval_const_int_typed(&inter_u16_overflow, ConstIntTy::Usize),
            Some(TypedConstInt {
                value: ConstIntVal::Unsigned(1),
                suffix: IntSuffix::Explicit(ConstIntTy::Usize),
                portable_ptr_width: false,
            })
        );

        let big_u128 = parse_snippet(
            "170141183460469231731687303715884105729",
            FragmentEntryPoint::Expr,
            ed,
        )
        .expect("parse big_u128");
        assert_eq!(
            eval_const_int_typed(&big_u128, ConstIntTy::U128).map(|r| r.value),
            Some(ConstIntVal::Unsigned(
                170_141_183_460_469_231_731_687_303_715_884_105_729
            ))
        );
    }

    #[test]
    fn nested_ptr_width_shifts_depth_30_finish_under_20ms() {
        let ed = RustEdition::Edition2024;

        let ones_src = build_nested_shift_expr("1_usize", "1_usize", "1_usize", 30);
        let ones_expr = parse_snippet(&ones_src, FragmentEntryPoint::Expr, ed).expect("parse ones");
        let t0 = Instant::now();
        let ones_res = eval_const_int_typed(&ones_expr, ConstIntTy::Usize);
        let elapsed_ones = t0.elapsed();
        assert_eq!(ones_res, None);
        assert!(
            elapsed_ones < Duration::from_millis(20),
            "depth-30 `1_usize << ...` took {elapsed_ones:?}, exceeding 20ms"
        );

        let portable_usize_src = build_nested_shift_expr("1_usize", "0_usize", "0_usize", 30);
        let portable_usize_expr =
            parse_snippet(&portable_usize_src, FragmentEntryPoint::Expr, ed).expect("parse zero");
        let t1 = Instant::now();
        let portable_usize_res = eval_const_int_typed(&portable_usize_expr, ConstIntTy::Usize);
        let elapsed_usize = t1.elapsed();
        assert_eq!(
            portable_usize_res,
            Some(TypedConstInt {
                value: ConstIntVal::Unsigned(1),
                suffix: IntSuffix::Explicit(ConstIntTy::Usize),
                portable_ptr_width: true,
            })
        );
        assert!(
            elapsed_usize < Duration::from_millis(20),
            "depth-30 portable usize shift took {elapsed_usize:?}, exceeding 20ms"
        );

        let portable_isize_src = build_nested_shift_expr("1_isize", "0_isize", "0_isize", 30);
        let portable_isize_expr =
            parse_snippet(&portable_isize_src, FragmentEntryPoint::Expr, ed).expect("parse isize");
        let t2 = Instant::now();
        let portable_isize_res = eval_const_int_typed(&portable_isize_expr, ConstIntTy::Isize);
        let elapsed_isize = t2.elapsed();
        assert_eq!(
            portable_isize_res,
            Some(TypedConstInt {
                value: ConstIntVal::Signed(1),
                suffix: IntSuffix::Explicit(ConstIntTy::Isize),
                portable_ptr_width: true,
            })
        );
        assert!(
            elapsed_isize < Duration::from_millis(20),
            "depth-30 portable isize shift took {elapsed_isize:?}, exceeding 20ms"
        );
    }

    #[test]
    fn deep_const_int_nesting_fails_closed_at_depth_cap() {
        let ed = RustEdition::Edition2024;
        let deep_depth = MAX_CONST_EVAL_DEPTH + 40;

        let mut add_src = String::new();
        for _ in 0..deep_depth {
            add_src.push_str("1 + (");
        }
        add_src.push('1');
        for _ in 0..deep_depth {
            add_src.push(')');
        }
        let add_expr = parse_snippet(&add_src, FragmentEntryPoint::Expr, ed).expect("parse add");
        assert_eq!(eval_const_int_typed(&add_expr, ConstIntTy::U64), None);

        let shift_src = build_nested_shift_expr("1_usize", "0_usize", "0_usize", deep_depth);
        let shift_expr =
            parse_snippet(&shift_src, FragmentEntryPoint::Expr, ed).expect("parse shift");
        assert_eq!(eval_const_int_typed(&shift_expr, ConstIntTy::Usize), None);

        let mut deep_rhs = String::from("1 << (");
        for _ in 0..deep_depth {
            deep_rhs.push_str("0_u8 + (");
        }
        deep_rhs.push_str("0_u8");
        for _ in 0..deep_depth {
            deep_rhs.push(')');
        }
        deep_rhs.push(')');
        let deep_rhs_expr =
            parse_snippet(&deep_rhs, FragmentEntryPoint::Expr, ed).expect("parse deep rhs");
        assert_eq!(eval_const_int_typed(&deep_rhs_expr, ConstIntTy::U64), None);

        fn balanced_sum(levels: usize) -> String {
            if levels == 0 {
                "0_u64".to_string()
            } else {
                let half = balanced_sum(levels - 1);
                format!("({half} + {half})")
            }
        }
        let within_budget = balanced_sum(8);
        let within_expr = parse_snippet(&within_budget, FragmentEntryPoint::Expr, ed)
            .expect("parse within budget");
        assert_eq!(
            eval_const_int_typed(&within_expr, ConstIntTy::U64),
            Some(TypedConstInt {
                value: ConstIntVal::Unsigned(0),
                suffix: IntSuffix::Explicit(ConstIntTy::U64),
                portable_ptr_width: true,
            })
        );
        let over_budget = balanced_sum(10);
        let over_expr =
            parse_snippet(&over_budget, FragmentEntryPoint::Expr, ed).expect("parse over budget");
        assert_eq!(
            eval_const_int_typed(&over_expr, ConstIntTy::U64),
            None,
            "shallow tree exceeding MAX_CONST_EVAL_NODES must fail closed"
        );
    }
}
