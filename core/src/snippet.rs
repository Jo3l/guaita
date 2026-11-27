// SPDX-License-Identifier: GPL-3.0-only
//! Validacion del snippet avanzado de un host.
//!
//! Un snippet es entrada hostil: se inserta dentro del `server{}` del host, asi que una llave de
//! mas cierra ese bloque y las directivas siguientes afectan a todos los vhosts. Aqui se comprueba
//! el equilibrio de llaves, los contextos prohibidos y que los `include` sean absolutos; el
//! conteo de `server{}` del fichero generado se verifica despues, en el generador.

/// Directivas que solo existen en contextos de nivel superior: si aparecen en un snippet, o
/// cierran el `server{}` o crean uno nuevo.
const FORBIDDEN: [&str; 6] = [
    "server",
    "http",
    "stream",
    "events",
    "worker_processes",
    "pid",
];

/// Quita comentarios y literales de una linea, para leer el primer token con seguridad.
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

    // 1. Equilibrio de llaves, ignorando comentarios y literales.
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
                    return Err(format!("linea {line}: llave de cierre sin apertura"));
                }
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err(format!(
            "faltan {depth} llave(s) de cierre: el snippet cerraria el bloque del host"
        ));
    }

    // 2. Contextos prohibidos e includes relativos.
    for (index, raw) in snippet.lines().enumerate() {
        let number = index + 1;
        let code = code_only(raw);
        let mut tokens = code.split_whitespace();
        let Some(first) = tokens.next() else { continue };

        if FORBIDDEN.contains(&first) {
            return Err(format!(
                "linea {number}: `{first}` no esta permitido en un snippet (contexto de nivel superior)"
            ));
        }
        if first == "include" {
            let Some(path) = tokens.next() else {
                return Err(format!("linea {number}: `include` sin ruta"));
            };
            if !path.starts_with('/') {
                return Err(format!(
                    "linea {number}: `include` debe usar ruta absoluta, no `{path}`"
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
        assert!(validate("# comentario con } suelto\nclient_max_body_size 1m;").is_ok());
    }

    #[test]
    fn rechaza_llave_de_mas() {
        let err = validate("client_max_body_size 1m;\n}\nserver { }").unwrap_err();
        assert!(err.contains("linea 2"), "{err}");
    }

    #[test]
    fn rechaza_llave_sin_cerrar() {
        let err = validate("location /x {").unwrap_err();
        assert!(err.contains("faltan 1"), "{err}");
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
            assert!(err.contains("no esta permitido"), "{snippet}: {err}");
        }
        // `server_name` no es `server`.
        assert!(validate("server_name otro.local;").is_ok());
    }

    #[test]
    fn rechaza_include_relativo() {
        let err = validate("include mime.types;").unwrap_err();
        assert!(err.contains("ruta absoluta"), "{err}");
        assert!(validate("include /etc/nginx/mime.types;").is_ok());
    }
}
