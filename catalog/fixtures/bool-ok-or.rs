pub fn positive(flag: bool, make_err: impl Fn() -> &'static str) -> (Result<(), &'static str>, Result<(), &'static str>, Result<(), &'static str>) {
    let a = if flag { Ok(()) } else { Err("bad") }; //~ bool-ok-or
    let b = flag.then_some(()).ok_or("bad"); //~ bool-ok-or
    let c = if flag { Ok(()) } else { Err(make_err()) }; //~ bool-ok-or
    (a, b, c)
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
