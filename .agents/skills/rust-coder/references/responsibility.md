# What belongs together?

Keep a helper, wrapper or public symbol when it serves a live caller, protects an invariant or separates dependencies. Check `std`, installed dependencies and workspace crates first. Remove unused tokens and mock-only traits.

Borrow independent fields directly. Give each new export one named path.

Extract an owner for related transitions, paired cleanup or a shared projection. Use a trait for a dependency boundary or multiple adapters. Otherwise consider a concrete type, standard trait or closure. Reserve `Arc<Inner>` for genuine shared handles.

Keep published import paths stable. A small crate may stay in one file.

Sources: [rust-analyzer Style — Order of Items](https://rust-analyzer.github.io/book/contributing/style.html), [Niko Matsakis on interprocedural conflicts](https://smallcultfollowing.com/babysteps/blog/2018/11/01/after-nll-interprocedural-conflicts/).
