use super::{GreenNodeView, SyntaxKind, SyntaxNode, TextRange, has_doc_fence_marker};

/// Control decision returned by `walk_green_matching`'s zero-allocation green predicate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GreenDecision {
    Descend,
    Skip,
    MatchAndDescend,
    MatchAndSkip,
}

#[inline]
fn materialize_green_child(
    parent_red: &SyntaxNode,
    child_green: &rowan::GreenNodeData,
    child_idx: usize,
    child_offset: u32,
) -> Option<SyntaxNode> {
    let child_len = child_green.text_len();
    if child_len > 0.into()
        && let Some(rowan::NodeOrToken::Node(n)) =
            parent_red.child_or_token_at_range(TextRange::at(child_offset.into(), child_len))
        && n.index() == child_idx
    {
        return Some(n);
    }
    parent_red
        .children_with_tokens()
        .nth(child_idx)
        .and_then(|el| el.into_node())
}

#[inline]
fn green_may_have_child_node(node: &rowan::GreenNodeData) -> bool {
    let mut iter = node.children();
    if iter.len() <= 2 {
        iter.any(|el| matches!(el, rowan::NodeOrToken::Node(_)))
    } else {
        true
    }
}

trait GreenMatchHandler {
    fn on_match(
        &mut self,
        view: GreenNodeView<'_>,
        offset: u32,
        materialize: impl FnMut() -> Option<SyntaxNode>,
    );
}

struct EagerHandler<F>(F);
impl<F: FnMut(SyntaxNode)> GreenMatchHandler for EagerHandler<F> {
    #[inline]
    fn on_match(
        &mut self,
        _view: GreenNodeView<'_>,
        _offset: u32,
        mut materialize: impl FnMut() -> Option<SyntaxNode>,
    ) {
        if let Some(node) = materialize() {
            (self.0)(node);
        }
    }
}

struct LazyHandler<F>(F);
impl<F: FnMut(GreenNodeView<'_>, u32, &mut dyn FnMut() -> Option<SyntaxNode>)> GreenMatchHandler
    for LazyHandler<F>
{
    #[inline]
    fn on_match(
        &mut self,
        view: GreenNodeView<'_>,
        offset: u32,
        mut materialize: impl FnMut() -> Option<SyntaxNode>,
    ) {
        (self.0)(view, offset, &mut materialize);
    }
}

/// Walks `root`'s immutable green tree in exact preorder with zero red-tree allocations on
/// non-matching nodes, lazily materializing red `SyntaxNode`s ONLY along active paths to matched
/// nodes via O(log N) binary-search `child_or_token_at_range`.
/// Returns the number of subtrees skipped because their 1-based depth exceeded `max_depth`.
pub(crate) fn walk_green_matching(
    root: &SyntaxNode,
    max_depth: usize,
    decide: impl FnMut(GreenNodeView<'_>) -> GreenDecision,
    on_match: impl FnMut(SyntaxNode),
) -> usize {
    walk_green_matching_inner(root, max_depth, decide, EagerHandler(on_match))
}

/// Variant of `walk_green_matching` that passes a lazy `materialize` closure to `on_match`,
/// avoiding red-tree ancestor materialization (`child_or_token_at_range`) when the caller inspects
/// the matched green node and decides not to emit anything.
pub(crate) fn walk_green_matching_lazy(
    root: &SyntaxNode,
    max_depth: usize,
    decide: impl FnMut(GreenNodeView<'_>) -> GreenDecision,
    on_match: impl FnMut(GreenNodeView<'_>, u32, &mut dyn FnMut() -> Option<SyntaxNode>),
) -> usize {
    walk_green_matching_inner(root, max_depth, decide, LazyHandler(on_match))
}

fn walk_green_matching_inner(
    root: &SyntaxNode,
    max_depth: usize,
    mut decide: impl FnMut(GreenNodeView<'_>) -> GreenDecision,
    mut handler: impl GreenMatchHandler,
) -> usize {
    struct WalkFrame<'g> {
        green: &'g rowan::GreenNodeData,
        child_idx_in_parent: usize,
        offset: u32,
        children: rowan::Children<'g>,
        next_child_idx: usize,
        next_child_offset: u32,
        red: Option<SyntaxNode>,
    }

    fn materialize_top(stack: &mut [WalkFrame<'_>]) -> Option<SyntaxNode> {
        let ready = stack.iter().rposition(|frame| frame.red.is_some())?;
        let mut current = stack[ready].red.clone()?;
        for frame in &mut stack[(ready + 1)..] {
            let child_red = materialize_green_child(
                &current,
                frame.green,
                frame.child_idx_in_parent,
                frame.offset,
            )?;
            frame.red = Some(child_red.clone());
            current = child_red;
        }
        Some(current)
    }

    if 1 > max_depth {
        return 1;
    }
    let root_green = root.green();
    let root_offset: u32 = root.text_range().start().into();
    match decide(GreenNodeView(root_green)) {
        GreenDecision::Skip => return 0,
        GreenDecision::MatchAndSkip => {
            handler.on_match(GreenNodeView(root_green), root_offset, || {
                Some(root.clone())
            });
            return 0;
        }
        GreenDecision::MatchAndDescend => {
            handler.on_match(GreenNodeView(root_green), root_offset, || {
                Some(root.clone())
            });
        }
        GreenDecision::Descend => {}
    }

    let mut skipped_deep = 0usize;
    let mut stack: Vec<WalkFrame<'_>> = Vec::with_capacity(64);
    stack.push(WalkFrame {
        green: root_green,
        child_idx_in_parent: 0,
        offset: root_offset,
        children: root_green.children(),
        next_child_idx: 0,
        next_child_offset: root_offset,
        red: Some(root.clone()),
    });

    while let Some(top) = stack.last_mut() {
        let Some(child) = top.children.next() else {
            stack.pop();
            continue;
        };
        let child_idx = top.next_child_idx;
        let child_offset = top.next_child_offset;
        top.next_child_idx += 1;
        let child_len: u32 = child.text_len().into();
        top.next_child_offset = child_offset + child_len;

        let rowan::NodeOrToken::Node(child_green) = child else {
            continue;
        };

        let child_depth = stack.len() + 1;
        if child_depth > max_depth {
            skipped_deep += 1;
            continue;
        }

        match decide(GreenNodeView(child_green)) {
            GreenDecision::Skip => {}
            GreenDecision::Descend => {
                if green_may_have_child_node(child_green) {
                    stack.push(WalkFrame {
                        green: child_green,
                        child_idx_in_parent: child_idx,
                        offset: child_offset,
                        children: child_green.children(),
                        next_child_idx: 0,
                        next_child_offset: child_offset,
                        red: None,
                    });
                }
            }
            GreenDecision::MatchAndSkip => {
                let mut cached_red: Option<SyntaxNode> = None;
                handler.on_match(GreenNodeView(child_green), child_offset, || {
                    if let Some(ref existing) = cached_red {
                        return Some(existing.clone());
                    }
                    let parent_red = materialize_top(&mut stack)?;
                    let node =
                        materialize_green_child(&parent_red, child_green, child_idx, child_offset)?;
                    cached_red = Some(node.clone());
                    Some(node)
                });
            }
            GreenDecision::MatchAndDescend => {
                if green_may_have_child_node(child_green) {
                    stack.push(WalkFrame {
                        green: child_green,
                        child_idx_in_parent: child_idx,
                        offset: child_offset,
                        children: child_green.children(),
                        next_child_idx: 0,
                        next_child_offset: child_offset,
                        red: None,
                    });
                    handler.on_match(GreenNodeView(child_green), child_offset, || {
                        materialize_top(&mut stack)
                    });
                } else {
                    let mut cached_red: Option<SyntaxNode> = None;
                    handler.on_match(GreenNodeView(child_green), child_offset, || {
                        if let Some(ref existing) = cached_red {
                            return Some(existing.clone());
                        }
                        let parent_red = materialize_top(&mut stack)?;
                        let node = materialize_green_child(
                            &parent_red,
                            child_green,
                            child_idx,
                            child_offset,
                        )?;
                        cached_red = Some(node.clone());
                        Some(node)
                    });
                }
            }
        }
    }

    skipped_deep
}

/// Zero-red-node green-tree collector for adjacent doc comment groups that contain at least one
/// fenced code block marker (` ``` ` or `~~~`).
///
/// When `fenced_spans` is non-empty (sorted, non-overlapping `(start, end)` byte spans of fenced
/// doc-comment groups from `parse_source_file_lazy`), skips all green subtrees outside those spans
/// and stops immediately once past the last span. Subtrees deeper than `max_depth` are skipped.
/// Materializes `host_node` lazily only when `on_group` invokes its `materialize_host` callback.
pub(crate) fn for_each_fenced_doc_group_green_in_spans<'a>(
    file_root: &'a SyntaxNode,
    fenced_spans: &[(u32, u32)],
    max_depth: usize,
    mut on_group: impl FnMut(&mut dyn FnMut() -> Option<SyntaxNode>, &[(usize, &'a str)]),
) {
    struct DocFrame<'g> {
        green: &'g rowan::GreenNodeData,
        child_idx: usize,
        offset: u32,
        children: rowan::Children<'g>,
        next_child_idx: usize,
        next_child_offset: u32,
    }

    if 1 > max_depth {
        return;
    }

    let root_green = file_root.green();
    let root_offset: u32 = file_root.text_range().start().into();
    let mut stack: Vec<DocFrame<'_>> = Vec::with_capacity(64);
    stack.push(DocFrame {
        green: root_green,
        child_idx: 0,
        offset: root_offset,
        children: root_green.children(),
        next_child_idx: 0,
        next_child_offset: root_offset,
    });

    let mut current_tokens: Vec<(usize, &'a str)> = Vec::new();
    let mut current_kind: Option<SyntaxKind> = None;
    let mut has_fence = false;
    let mut owner_path: Vec<(usize, u32, &'a rowan::GreenNodeData)> = Vec::new();
    let use_spans = !fenced_spans.is_empty();
    let mut span_idx = 0usize;

    let mut flush = |tokens: &mut Vec<(usize, &'a str)>,
                     kind: &mut Option<SyntaxKind>,
                     fence: &mut bool,
                     path: &mut Vec<(usize, u32, &'a rowan::GreenNodeData)>| {
        if !tokens.is_empty() && *fence {
            let mut cached_host: Option<SyntaxNode> = None;
            let mut materialize_host = || -> Option<SyntaxNode> {
                if let Some(ref existing) = cached_host {
                    return Some(existing.clone());
                }
                let mut host = file_root.clone();
                for &(c_idx, c_off, c_green) in path.iter() {
                    host = materialize_green_child(&host, c_green, c_idx, c_off)?;
                }
                cached_host = Some(host.clone());
                Some(host)
            };
            on_group(&mut materialize_host, tokens.as_slice());
        }
        tokens.clear();
        *kind = None;
        *fence = false;
        path.clear();
    };

    while let Some(top) = stack.last_mut() {
        let Some(child) = top.children.next() else {
            stack.pop();
            continue;
        };
        let child_idx = top.next_child_idx;
        let child_offset = top.next_child_offset;
        top.next_child_idx += 1;
        let child_len: u32 = child.text_len().into();
        let child_end = child_offset + child_len;
        top.next_child_offset = child_end;

        if use_spans {
            while span_idx < fenced_spans.len() && fenced_spans[span_idx].1 <= child_offset {
                if !current_tokens.is_empty() {
                    flush(
                        &mut current_tokens,
                        &mut current_kind,
                        &mut has_fence,
                        &mut owner_path,
                    );
                }
                span_idx += 1;
            }
            if span_idx >= fenced_spans.len() {
                break;
            }
        }

        match child {
            rowan::NodeOrToken::Node(child_green) => {
                if (use_spans && child_len > 0 && child_end <= fenced_spans[span_idx].0)
                    || stack.len() + 1 > max_depth
                {
                    if !current_tokens.is_empty() {
                        flush(
                            &mut current_tokens,
                            &mut current_kind,
                            &mut has_fence,
                            &mut owner_path,
                        );
                    }
                    continue;
                }
                stack.push(DocFrame {
                    green: child_green,
                    child_idx,
                    offset: child_offset,
                    children: child_green.children(),
                    next_child_idx: 0,
                    next_child_offset: child_offset,
                });
            }
            rowan::NodeOrToken::Token(tok) => {
                if use_spans && child_end <= fenced_spans[span_idx].0 {
                    if !current_tokens.is_empty() {
                        flush(
                            &mut current_tokens,
                            &mut current_kind,
                            &mut has_fence,
                            &mut owner_path,
                        );
                    }
                    continue;
                }
                let tk = SyntaxKind::from(tok.kind().0);
                match tk {
                    SyntaxKind::INNER_DOC_COMMENT | SyntaxKind::OUTER_DOC_COMMENT => {
                        if current_kind.is_some_and(|prev| prev != tk) {
                            flush(
                                &mut current_tokens,
                                &mut current_kind,
                                &mut has_fence,
                                &mut owner_path,
                            );
                        }
                        if current_tokens.is_empty() {
                            current_kind = Some(tk);
                            let mut owner_depth = 0usize;
                            for (idx, frame) in stack.iter().enumerate().rev() {
                                if SyntaxKind::from(frame.green.kind().0) != SyntaxKind::DOC_COMMENT
                                {
                                    owner_depth = idx;
                                    break;
                                }
                            }
                            owner_path.clear();
                            for frame in &stack[1..=owner_depth] {
                                owner_path.push((frame.child_idx, frame.offset, frame.green));
                            }
                        }
                        let text = tok.text();
                        if !has_fence && has_doc_fence_marker(text) {
                            has_fence = true;
                        }
                        current_tokens.push((child_offset as usize, text));
                    }
                    SyntaxKind::WHITESPACE => {
                        if !current_tokens.is_empty() {
                            let mut nl = 0usize;
                            for &b in tok.text().as_bytes() {
                                if b == b'\n' {
                                    nl += 1;
                                    if nl >= 2 {
                                        flush(
                                            &mut current_tokens,
                                            &mut current_kind,
                                            &mut has_fence,
                                            &mut owner_path,
                                        );
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    _ => {
                        if !current_tokens.is_empty() {
                            flush(
                                &mut current_tokens,
                                &mut current_kind,
                                &mut has_fence,
                                &mut owner_path,
                            );
                        }
                    }
                }
            }
        }
    }
    flush(
        &mut current_tokens,
        &mut current_kind,
        &mut has_fence,
        &mut owner_path,
    );
}
