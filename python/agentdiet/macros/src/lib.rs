//! Attribute macros of the Python binding of the AgentDiet core library.
//!
//! `#[catch_panics]`, on a `#[pyfunction]` or a `#[pymethods]` block (above
//! pyo3's attribute), runs each function body under `catch_unwind`: a panic
//! raises `agentdiet.InternalError`, an `Exception`, where pyo3 would raise
//! `pyo3_runtime.PanicException`, a `BaseException` that the callers'
//! `except Exception` handlers, written to fail closed, let through. A body
//! returning `PyResult<T>` keeps its signature; any other return type `T`
//! becomes `PyResult<T>`, which pyo3 converts the same way. The bodies go
//! to `crate::panics::guard` and `guard_result` of the binding crate.

use proc_macro::TokenStream;
use quote::quote;
use syn::{parse_macro_input, parse_quote, Block, ImplItem, Item, ReturnType, Signature, Type};

#[proc_macro_attribute]
pub fn catch_panics(attribute: TokenStream, item: TokenStream) -> TokenStream {
    if !attribute.is_empty() {
        return syn::Error::new(
            proc_macro2::Span::call_site(),
            "catch_panics takes no argument",
        )
        .to_compile_error()
        .into();
    }

    let mut item = parse_macro_input!(item as Item);
    match &mut item {
        Item::Fn(function) => guard(&mut function.sig, &mut function.block),
        Item::Impl(block) => {
            for member in &mut block.items {
                if let ImplItem::Fn(method) = member {
                    guard(&mut method.sig, &mut method.block);
                }
            }
        }
        other => {
            return syn::Error::new_spanned(other, "catch_panics goes on a function or an impl")
                .to_compile_error()
                .into();
        }
    }
    quote!(#item).into()
}

fn guard(signature: &mut Signature, block: &mut Block) {
    let body = block.clone();
    let output = match &signature.output {
        ReturnType::Default => None,
        ReturnType::Type(_, output) => Some(output.as_ref().clone()),
    };

    *block = match output {
        Some(output) if is_py_result(&output) => {
            parse_quote!({ crate::panics::guard_result(move || #body) })
        }
        Some(output) => {
            signature.output = parse_quote!(-> ::pyo3::PyResult<#output>);
            parse_quote!({ crate::panics::guard(move || #body) })
        }
        None => {
            signature.output = parse_quote!(-> ::pyo3::PyResult<()>);
            parse_quote!({ crate::panics::guard(move || #body) })
        }
    };
}

fn is_py_result(output: &Type) -> bool {
    match output {
        Type::Path(path) => path
            .path
            .segments
            .last()
            .is_some_and(|segment| segment.ident == "PyResult"),
        _ => false,
    }
}
