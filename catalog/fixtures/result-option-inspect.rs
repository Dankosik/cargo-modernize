//@ msrv: 1.76

fn record(_v: &i32) {}
fn log_by_value(_v: i32) {}

pub fn demo(
    opt: Option<i32>,
    res: Result<i32, &str>,
    items: &[i32],
    mut_vec: Option<Vec<i32>>,
    mut_ref_vec: Option<&mut Vec<i32>>,
) {
    let _a = opt.map(|v| { //~ result-option-inspect
        record(&v);
        v
    });

    let _b = res.map_err(|e| { eprintln!("{e}"); e }); //~ result-option-inspect

    #[allow(unused)]
    opt.map(|r#type| { //~ result-option-inspect
        record(&r#type);
        r#type
    });

    // Negative cases: mutates binding, unused binding, by-value arg, transforms value, or iterator `.map`
    let _neg_mutate = opt.map(|mut v| {
        v += 1;
        v
    });
    let _neg_mut_method = mut_vec.map(|mut v| {
        v.push(1);
        v
    });
    let _neg_mut_ref_method = mut_ref_vec.map(|v| {
        v.push(1);
        v
    });
    let _neg_by_value = opt.map(|v| {
        log_by_value(v);
        v
    });
    let _neg_unused_param = opt.map(|v| {
        eprintln!("enter");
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

pub struct Limited<B>(pub B);
impl<B> Limited<B> {
    pub fn new(b: B) -> Self {
        Self(b)
    }
    pub fn map_err<F: FnOnce(&str) -> &str>(self, _f: F) -> Self {
        self
    }
}

pub fn negative_non_result_map_err(body: i32) -> Limited<i32> {
    Limited::new(body).map_err(|e| {
        eprintln!("{e}");
        e
    })
}
