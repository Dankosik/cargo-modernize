//@ msrv: 1.76

fn record(_v: &i32) {}

pub fn demo(opt: Option<i32>, res: Result<i32, &str>, items: &[i32]) {
    let _a = opt.inspect(|v| {
        record(&v);
    });

    let _b = res.inspect_err(|e| { eprintln!("{e}"); });

    // Negative cases: mutates binding, transforms value, or iterator `.map`
    let _neg_mutate = opt.map(|mut v| {
        v += 1;
        v
    });
    let _neg_shadow = opt.map(|v| {
        let v = v + 1;
        v
    });
    let _neg_transform = opt.map(|v| {
        record(&v);
        v + 1
    });
    let _neg_iter: Vec<i32> = items
        .iter()
        .map(|x| {
            record(x);
            *x
        })
        .collect();
}
