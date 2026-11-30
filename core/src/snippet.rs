// SPDX-License-Identifier: GPL-3.0-only
//! Validation of a host's advanced snippet.
//!
//! A snippet is hostile input: it is inserted inside the host's `server{}`, so one extra brace
//! closes that block and the following directives affect every vhost. Here we check brace
//! balance, forbidden contexts and that `include` paths are absolute; the `server{}` count of the
//! generated file is verified later, in the generator.

/// Directives that only exist in top-level contexts: if they appear in a snippet, they either
/// close the `server{}` or create a new one.
const FORBIDDEN: [&str; 6] = [
    "server",
    "http",
    "stream",
    "events",
    "worker_processes",
    "pid",
];

/// Strips comments and literals from a line, to read the first token safely.
fn code_only(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut quote: Option<char> = None;
    for ch in line.chars() {
        match quote {
            Some(q) => {
                if ch == q {
                    quote = None;
                }
            }
            None => {
                if ch == '#' {
                    break;
                }
                if ch == '"' || ch == '\'' {
                    quote = Some(ch);
                } else {
                    out.push(ch);
                }
            }
        }
    }
    out
}

pub fn validate(snippet: &str) -> Result<(), String> {
    if snippet.trim().is_empty() {
        return Ok(());
    }

    // 1. Brace balance, ignoring comments and literals.
    let mut depth: i32 = 0;
    let mut quote: Option<char> = None;
    let mut comment = false;
    let mut line = 1usize;

    for ch in snippet.chars() {
        if ch == '\n' {
            line += 1;
            comment = false;
            continue;
        }
        if comment {
            continue;
        }
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '#' => comment = true,
            '"' | '\'' => quote = Some(ch),
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth < 0 {
                    return Err(format!("line {line}: closing brace without an opening one"));
                }
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err(format!(
            "missing {depth} closing brace(s): the snippet would close the host block"
        ));
    }

    // 2. Forbidden contexts and relative includes.
    for (index, raw) in snippet.lines().enumerate() {
        let number = index + 1;
        let code = code_only(raw);
        let mut tokens = code.split_whitespace();
        let Some(first) = tokens.next() else { continue };

        if FORBIDDEN.contains(&first) {
            return Err(format!(
                "line {number}: `{first}` is not allowed in a snippet (top-level context)"
            ));
        }
        if first == "include" {
            let Some(path) = tokens.next() else {
                return Err(format!("line {number}: `include` without a path"));
            };
            if !path.starts_with('/') {
                return Err(format!(
                    "line {number}: `include` must use an absolute path, not `{path}`"
                ));
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::validate;

    #[test]
    fn acepta_directivas_normales() {
        assert!(validate("client_max_body_size 10m;").is_ok());
        assert!(validate("location /api { proxy_pass http://127.0.0.1:3080; }").is_ok());
        assert!(validate("").is_ok());
        assert!(validate("add_header X-Guaita \"a{b}\" always;").is_ok());
        assert!(validate("# comment with a stray }\nclient_max_body_size 1m;").is_ok());
    }

    #[test]
    fn rechaza_llave_de_mas() {
        let err = validate("client_max_body_size 1m;\n}\nserver { }").unwrap_err();
        assert!(err.contains("line 2"), "{err}");
    }

    #[test]
    fn rechaza_llave_sin_cerrar() {
        let err = validate("location /x {").unwrap_err();
        assert!(err.contains("missing 1"), "{err}");
    }

    #[test]
    fn rechaza_contextos_de_nivel_superior() {
        for snippet in [
            "server { listen 80; }",
            "http { }",
            "events { }",
            "stream { }",
        ] {
            let err = validate(snippet).unwrap_err();
            assert!(err.contains("is not allowed"), "{snippet}: {err}");
        }
        // `server_name` is not `server`.
        assert!(validate("server_name other.local;").is_ok());
    }

    #[test]
    fn rechaza_include_relativo() {
        let err = validate("include mime.types;").unwrap_err();
        assert!(err.contains("absolute path"), "{err}");
        assert!(validate("include /etc/nginx/mime.types;").is_ok());
    }
}
