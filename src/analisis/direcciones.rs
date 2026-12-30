use super::rfc2047;

#[derive(Debug, Default, Clone)]
pub struct Direccion {
    pub nombre: String,
    pub direccion: String,
}

#[derive(Default)]
struct Parcial {
    fuera: String,
    angulo: Option<String>,
    comentario: String,
    con_arroba: bool,
}

impl Parcial {
    fn cerrar(&mut self, salida: &mut Vec<Direccion>) {
        let p = std::mem::take(self);
        let fuera = p.fuera.trim();
        let (direccion, nombre) = match p.angulo {
            Some(a) => (a.trim().to_owned(), fuera.to_owned()),
            None if fuera.contains('@') => (fuera.to_owned(), p.comentario),
            None => (String::new(), fuera.to_owned()),
        };
        let nombre = rfc2047::decodificar(nombre.trim()).texto;
        if !direccion.is_empty() || !nombre.is_empty() {
            salida.push(Direccion { nombre, direccion });
        }
    }
}

pub fn lista(valor: &str) -> Vec<Direccion> {
    let mut salida = Vec::new();
    let mut p = Parcial::default();
    let (mut comillas, mut nivel, mut en_angulo, mut escape) = (false, 0u32, false, false);
    for c in valor.chars() {
        if escape {
            escape = false;
        } else if c == '\\' && (comillas || nivel > 0) {
            escape = true;
            continue;
        } else if nivel > 0 {
            match c {
                '(' => nivel += 1,
                ')' => nivel -= 1,
                _ => {}
            }
            if nivel > 0 {
                p.comentario.push(c);
            }
            continue;
        } else if c == '"' {
            comillas = !comillas;
            continue;
        } else if !comillas {
            match c {
                '(' => {
                    nivel = 1;
                    continue;
                }
                '<' => {
                    en_angulo = true;
                    p.angulo = Some(String::new());
                    continue;
                }
                '>' if en_angulo => {
                    en_angulo = false;
                    continue;
                }
                ',' | ';' if !en_angulo => {
                    p.cerrar(&mut salida);
                    continue;
                }
                ':' if !en_angulo && !p.con_arroba => {
                    p.fuera.clear();
                    continue;
                }
                _ => {}
            }
        }
        match (&mut p.angulo, en_angulo) {
            (Some(a), true) => a.push(c),
            _ => {
                p.con_arroba |= c == '@';
                p.fuera.push(c);
            }
        }
    }
    p.cerrar(&mut salida);
    salida
}
