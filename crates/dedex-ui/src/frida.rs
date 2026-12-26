//! One-click Frida Java/Kotlin & Native `.so` hook script generator.

fn escape_js_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn is_valid_js_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_' || first == '$')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

/// Converts a DEX/Java type string into a Frida `overload(...)` type argument.
fn to_frida_type(ty: &str) -> String {
    let trimmed = ty.trim();
    match trimmed {
        "Z" | "boolean" => "boolean".to_string(),
        "B" | "byte" => "byte".to_string(),
        "S" | "short" => "short".to_string(),
        "C" | "char" => "char".to_string(),
        "I" | "int" => "int".to_string(),
        "J" | "long" => "long".to_string(),
        "F" | "float" => "float".to_string(),
        "D" | "double" => "double".to_string(),
        _ if trimmed.starts_with('L') && trimmed.ends_with(';') => {
            trimmed[1..trimmed.len() - 1].replace('/', ".")
        }
        _ => trimmed.replace('$', "."),
    }
}

/// Parses a Java/DEX method signature header like `boolean isAuthorized(String arg0, int arg1)`
/// or DEX `(Ljava/lang/String;I)Z` into `(param_types, return_type)`.
#[must_use]
pub fn parse_signature_types(sig: &str) -> (Vec<String>, String) {
    let trimmed = sig.trim();
    if let (Some(open), Some(close)) = (trimmed.find('('), trimmed.rfind(')')) {
        if close > open {
            let params_raw = trimmed[open + 1..close].trim();
            let after_close = trimmed[close + 1..].trim();
            if !after_close.is_empty() && !after_close.starts_with('{') {
                // DEX-style `(Ljava/lang/String;I)Z`
                let mut params = Vec::new();
                let bytes = params_raw.as_bytes();
                let mut i = 0;
                while i < bytes.len() {
                    let start = i;
                    while i < bytes.len() && bytes[i] == b'[' {
                        i += 1;
                    }
                    if i < bytes.len() && bytes[i] == b'L' {
                        if let Some(semi) = params_raw[i..].find(';') {
                            i += semi + 1;
                        } else {
                            break;
                        }
                    } else if i < bytes.len() {
                        i += 1;
                    }
                    params.push(params_raw[start..i].to_string());
                }
                return (params, after_close.to_string());
            }
            let prefix = trimmed[..open].trim();
            let prefix_tokens: Vec<&str> = prefix.split_whitespace().collect();
            let ret_ty = if prefix_tokens.len() >= 2 {
                prefix_tokens[prefix_tokens.len() - 2].to_string()
            } else {
                "void".to_string()
            };
            let params = if params_raw.is_empty() {
                Vec::new()
            } else {
                params_raw
                    .split(',')
                    .filter_map(|p| {
                        let mut parts = p.split_whitespace().collect::<Vec<_>>();
                        if parts.len() >= 2 {
                            parts.pop();
                            Some(parts.join(" "))
                        } else {
                            parts.first().map(|s| (*s).to_string())
                        }
                    })
                    .collect()
            };
            return (params, ret_ty);
        }
    }
    (Vec::new(), "Object".to_string())
}

/// Generates an overload-safe Frida `Java.perform(...)` hook for a Java/Kotlin method.
#[must_use]
pub fn generate_frida_java_hook(
    class_java_name: &str,
    method_name: &str,
    param_types: &[String],
    return_type: &str,
) -> String {
    if method_name == "<clinit>" {
        let frida_cls = escape_js_str(&class_java_name.replace('/', "."));
        return format!(
            "// Static initializer (<clinit>) for \"{frida_cls}\" cannot be hooked directly via Java.use.\n\
             // Hook Java.classFactory.loader or a constructor ($init) instead.\n"
        );
    }

    let frida_cls = escape_js_str(&class_java_name.replace('/', "."));
    let js_method = if method_name == "<init>" {
        "$init"
    } else {
        method_name
    };
    let member_access = if is_valid_js_ident(js_method) {
        format!(".{js_method}")
    } else {
        format!("[\"{}\"]", escape_js_str(js_method))
    };
    let arg_names: Vec<String> = (0..param_types.len()).map(|i| format!("arg{i}")).collect();
    let arg_list = arg_names.join(", ");
    let overload_args: Vec<String> = param_types
        .iter()
        .map(|t| format!("'{}'", escape_js_str(&to_frida_type(t))))
        .collect();
    let target_expr = if param_types.is_empty() && method_name != "<init>" {
        format!("Target{member_access}.overload()")
    } else {
        format!(
            "Target{member_access}.overload({})",
            overload_args.join(", ")
        )
    };
    let log_args = if arg_names.is_empty() {
        String::new()
    } else {
        let joined = arg_names
            .iter()
            .map(|a| format!("\"{a}=\" + {a}"))
            .collect::<Vec<_>>()
            .join(" + \", \" + ");
        format!("        console.log(\"[DeDex]   args: \" + {joined});\n")
    };
    let safe_method_log = escape_js_str(method_name);
    let is_void = matches!(return_type.trim(), "V" | "void");
    let ret_tail = if is_void {
        "        return;"
    } else {
        let bypass_hint = match return_type.trim() {
            "Z" | "boolean" => "        // return true; // Uncomment to force return true",
            "I" | "int" | "J" | "long" => {
                "        // return 1; // Uncomment to override numeric return"
            }
            _ => "        // return null; // Uncomment to override object return",
        };
        return format!(
            "// Auto-generated by DeDex Frida Hook Generator\n\
             Java.perform(function () {{\n\
             \x20   var Target = Java.use(\"{frida_cls}\");\n\
             \x20   {target_expr}.implementation = function ({arg_list}) {{\n\
             \x20       console.log(\"[DeDex] -> {frida_cls}.{safe_method_log}()\");\n\
             {log_args}\
             \x20       var ret = this{member_access}({arg_list});\n\
             \x20       console.log(\"[DeDex] <- {safe_method_log} returned: \" + ret);\n\
             {bypass_hint}\n\
             \x20       return ret;\n\
             \x20   }};\n\
             }});\n"
        );
    };

    format!(
        "// Auto-generated by DeDex Frida Hook Generator\n\
         Java.perform(function () {{\n\
         \x20   var Target = Java.use(\"{frida_cls}\");\n\
         \x20   {target_expr}.implementation = function ({arg_list}) {{\n\
         \x20       console.log(\"[DeDex] -> {frida_cls}.{safe_method_log}()\");\n\
         {log_args}\
         \x20       this{member_access}({arg_list});\n\
         {ret_tail}\n\
         \x20   }};\n\
         }});\n"
    )
}

/// Generates a Frida `Interceptor.attach` hook for a native `.so` exported symbol.
#[must_use]
pub fn generate_frida_native_hook(lib_name: &str, symbol_name: &str) -> String {
    let base_lib = escape_js_str(lib_name.rsplit(['/', '\\']).next().unwrap_or(lib_name));
    let safe_sym = escape_js_str(symbol_name);
    format!(
        "// Auto-generated by DeDex Native Frida Hook Generator\n\
         var addr = Module.findExportByName(\"{base_lib}\", \"{safe_sym}\");\n\
         if (addr) {{\n\
         \x20   Interceptor.attach(addr, {{\n\
         \x20       onEnter: function (args) {{\n\
         \x20           console.log(\"[DeDex] -> {base_lib}!{safe_sym}(\" + args[0] + \", \" + args[1] + \")\");\n\
         \x20       }},\n\
         \x20       onLeave: function (retval) {{\n\
         \x20           console.log(\"[DeDex] <- {safe_sym} retval=\" + retval);\n\
         \x20       }}\n\
         \x20   }});\n\
         }} else {{\n\
         \x20   console.log(\"[DeDex] Export not found: {base_lib}!{safe_sym}\");\n\
         }}\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frida_java_and_native_hooks_include_overloads_and_escape_js() {
        let java_hook = generate_frida_java_hook(
            "com.example.AuthManager",
            "isAuthorized",
            &["Ljava/lang/String;".to_string(), "I".to_string()],
            "Z",
        );
        assert!(java_hook.contains("Java.use(\"com.example.AuthManager\")"));
        assert!(java_hook.contains(".overload('java.lang.String', 'int')"));
        assert!(java_hook.contains("return true;"));

        let (params, ret) = parse_signature_types("public boolean check(String token, int flags)");
        assert_eq!(params, vec!["String", "int"]);
        assert_eq!(ret, "boolean");

        let injected = generate_frida_native_hook("lib/arm64-v8a/libfoo.so", "bad\";evil();//");
        assert!(!injected.contains("\"bad\";evil()"));
        assert!(injected.contains("bad\\\";evil();//"));
    }
}
