pub struct CustomErr;
impl CustomErr {
    pub fn new() -> Self {
        Self
    }
}

pub fn positive(
    flag: bool,
    make_err: impl Fn() -> &'static str,
    errors: Vec<String>,
) -> (
    Result<(), &'static str>,
    Result<(), &'static str>,
    Result<(), &'static str>,
    Result<(), CustomErr>,
    Result<(), Vec<String>>,
) {
    let a = if flag { Ok(()) } else { Err("bad") }; //~ bool-ok-or
    let b = flag.then_some(()).ok_or("bad"); //~ bool-ok-or
    let c = if flag { Ok(()) } else { Err(make_err()) }; //~ bool-ok-or
    let d = if flag { Ok(()) } else { Err(CustomErr::new()) }; //~ bool-ok-or
    let e = if flag { Ok(()) } else { Err(errors) }; //~ bool-ok-or
    (a, b, c, d, e)
}

pub fn positive_guard_negated(valid: bool) -> Result<(), &'static str> {
    if !valid { //~ bool-ok-or
        return Err("invalid");
    }
    Ok(())
}

pub fn positive_guard_neq(a: usize, b: usize) -> Result<(), &'static str> {
    if a != b { //~ bool-ok-or
        return Err("mismatch");
    }
    Ok(())
}

fn fmt_err(_k: &str, _detail: &str) -> String {
    String::new()
}

pub fn positive_guard_multiline_reindent(ok: bool, key: &str) -> Result<(), String> {
    if !ok { //~ bool-ok-or
        return Err(fmt_err(
            key,
            r#"
        keep raw indent
    "#,
        ));
    }
    Ok(())
}

pub fn negative(opt: Option<i32>, flag: bool) -> (Result<i32, &'static str>, Result<i32, &'static str>) {
    let a = if let Some(v) = opt { Ok(v) } else { Err("missing") };
    let b = if flag { Ok(1) } else { Err("bad") };
    (a, b)
}

pub fn negative_escaping_try(flag: bool, make: impl Fn() -> Result<&'static str, &'static str>) -> Result<(), &'static str> {
    if !flag {
        return Err(make()?);
    }
    Ok(())
}

pub fn negative_else_if(primary: bool, secondary: bool) -> Result<(), &'static str> {
    if primary {
        Err("primary")
    } else if secondary {
        Err("secondary")
    } else {
        Ok(())
    }
}

pub fn negative_compound_and_ordering_guards(enabled: bool, local: bool, value: f64) -> Result<(), &'static str> {
    if enabled && !local {
        return Err("requires local dev");
    }
    if !value.is_finite() || value <= 0.0 {
        return Err("must be finite positive");
    }
    if value > 100.0 {
        return Err("too large");
    }
    Ok(())
}

pub fn negative_positive_guard_and_multi_guard_symmetry(empty: bool, valid: bool) -> Result<(), &'static str> {
    if empty {
        return Err("empty");
    }
    if !valid {
        return Err("invalid");
    }
    Ok(())
}

pub fn negative_method_guard_empty(s: &str) -> Result<(), &'static str> {
    if s.trim().is_empty() {
        return Err("empty");
    }
    Ok(())
}

pub fn negative_method_guard_is_none(opt: Option<i32>) -> Result<(), &'static str> {
    if opt.is_none() {
        return Err("missing");
    }
    Ok(())
}

pub fn negative_reversed_compound_if_else(a: bool, b: bool) -> Result<(), &'static str> {
    if a && !b {
        Err("bad")
    } else {
        Ok(())
    }
}

pub fn negative_reversed_method_if_else(s: &str) -> Result<(), &'static str> {
    if s.contains('\n') {
        Err("newline")
    } else {
        Ok(())
    }
}

pub struct DropUnitErr;
impl Drop for DropUnitErr {
    fn drop(&mut self) {}
}

pub fn positive_drop_unit_struct_is_lazy(ok: bool) -> Result<(), DropUnitErr> {
    if ok { Ok(()) } else { Err(DropUnitErr) } //~ bool-ok-or
}

pub fn negative_temp_guard_refcell(c: &core::cell::RefCell<bool>) -> Result<(), bool> {
    if *c.borrow() {
        Ok(())
    } else {
        Err({
            *c.borrow_mut() = true;
            false
        })
    }
}
