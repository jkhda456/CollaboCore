//! XML as the VPN profiles that are not property lists use it (Windows' VPNv2 ProfileXML, Cisco's
//! AnyConnect profiles, OpenConnect's auth forms): elements, attributes and text, read into a
//! tree. No DTDs or namespaces (a prefix stays part of the name; `local` compares without it).
use super::plist::unescape;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Element {
    pub name: String,
    pub attributes: Vec<(String, String)>,
    pub children: Vec<Element>,
    /// The text directly inside it (CDATA included), trimmed.
    pub text: String,
}

impl Element {
    /// The name without a namespace prefix.
    pub fn local(&self) -> &str {
        self.name.rsplit(':').next().unwrap_or(&self.name)
    }

    pub fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    /// The first child of that (local) name, case aside.
    pub fn child(&self, name: &str) -> Option<&Element> {
        self.children.iter().find(|c| c.local().eq_ignore_ascii_case(name))
    }

    pub fn children_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Element> + 'a {
        self.children.iter().filter(move |c| c.local().eq_ignore_ascii_case(name))
    }

    /// The text of the child at this path ("NativeProfile/Servers").
    pub fn text_at(&self, path: &str) -> Option<&str> {
        let mut element = self;
        for part in path.split('/') {
            element = element.child(part)?;
        }
        Some(element.text.as_str())
    }

    /// The first element of that name anywhere below (itself included).
    pub fn find(&self, name: &str) -> Option<&Element> {
        if self.local().eq_ignore_ascii_case(name) {
            return Some(self);
        }
        self.children.iter().find_map(|c| c.find(name))
    }
}

struct Reader<'a> {
    text: &'a str,
    at: usize,
}

impl Reader<'_> {
    fn skip_misc(&mut self) -> Result<(), String> {
        loop {
            let rest = &self.text[self.at..];
            let trimmed = rest.trim_start();
            self.at += rest.len() - trimmed.len();
            if trimmed.starts_with("<!--") {
                self.at += trimmed.find("-->").ok_or("a comment that does not end")? + 3;
            } else if trimmed.starts_with("<?") {
                self.at += trimmed.find("?>").ok_or("a declaration that does not end")? + 2;
            } else if trimmed.starts_with("<!") && !trimmed.starts_with("<![CDATA[") {
                self.at += trimmed.find('>').ok_or("a declaration that does not end")? + 1;
            } else {
                return Ok(());
            }
        }
    }

    /// The element starting at `<`.
    fn element(&mut self, depth: usize) -> Result<Element, String> {
        if depth > 64 {
            return Err("elements nested too deep".into());
        }
        let rest = &self.text[self.at..];
        if !rest.starts_with('<') {
            return Err("an element was expected".into());
        }
        // The start tag, quotes respected.
        let mut end = None;
        let mut quote = None;
        for (i, c) in rest.char_indices().skip(1) {
            match (quote, c) {
                (Some(q), c) if c == q => quote = None,
                (Some(_), _) => {}
                (None, '"' | '\'') => quote = Some(c),
                (None, '>') => {
                    end = Some(i);
                    break;
                }
                _ => {}
            }
        }
        let end = end.ok_or("a tag that does not end")?;
        let inner = &rest[1..end];
        self.at += end + 1;
        let self_closing = inner.ends_with('/');
        let inner = inner.trim_end_matches('/');
        let name_end = inner.find(|c: char| c.is_whitespace()).unwrap_or(inner.len());
        let mut element = Element { name: inner[..name_end].to_string(), ..Element::default() };
        if element.name.is_empty() || element.name.starts_with('/') {
            return Err(format!("<{inner}> where an element was expected"));
        }
        element.attributes = attributes(&inner[name_end..]);
        if self_closing {
            return Ok(element);
        }
        let mut text = String::new();
        loop {
            let rest = &self.text[self.at..];
            let next = rest.find('<').ok_or_else(|| format!("<{}> is not closed", element.name))?;
            text.push_str(&unescape(&rest[..next]));
            self.at += next;
            let rest = &self.text[self.at..];
            if let Some(cdata) = rest.strip_prefix("<![CDATA[") {
                let close = cdata.find("]]>").ok_or("a CDATA section that does not end")?;
                text.push_str(&cdata[..close]);
                self.at += 9 + close + 3;
            } else if rest.starts_with("<!--") || rest.starts_with("<?") {
                self.skip_misc()?;
            } else if let Some(closing) = rest.strip_prefix("</") {
                let close = closing.find('>').ok_or("a tag that does not end")?;
                if closing[..close].trim() != element.name {
                    return Err(format!("<{}> closed by </{}>", element.name, closing[..close].trim()));
                }
                self.at += 2 + close + 1;
                element.text = text.trim().to_string();
                return Ok(element);
            } else {
                let child = self.element(depth + 1)?;
                element.children.push(child);
            }
        }
    }
}

fn attributes(mut text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    loop {
        text = text.trim_start();
        let Some(eq) = text.find('=') else { break };
        let name = text[..eq].trim().to_string();
        let value = text[eq + 1..].trim_start();
        let Some(quote) = value.chars().next().filter(|c| *c == '"' || *c == '\'') else { break };
        let Some(close) = value[1..].find(quote) else { break };
        out.push((name, unescape(&value[1..1 + close])));
        text = &value[1 + close + 1..];
    }
    out
}

/// The document's root element.
pub fn parse(text: &str) -> Result<Element, String> {
    let text = text.trim_start_matches('\u{feff}');
    let mut reader = Reader { text, at: 0 };
    reader.skip_misc()?;
    reader.element(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_profile() {
        let root = parse(
            "<?xml version=\"1.0\"?>\n<!-- c -->\n<VPNProfile a='1' b=\"x &amp; y\">\n  <NativeProfile><Servers>vpn.example.com;Office</Servers>\n\
             <Empty/><Eap><![CDATA[<raw>]]></Eap></NativeProfile>\n  <x:Route><Address>10.0.0.0</Address></x:Route>\n</VPNProfile>",
        )
        .unwrap();
        assert_eq!(root.name, "VPNProfile");
        assert_eq!(root.attribute("b"), Some("x & y"));
        assert_eq!(root.text_at("NativeProfile/Servers"), Some("vpn.example.com;Office"));
        assert_eq!(root.text_at("NativeProfile/Eap"), Some("<raw>"));
        assert_eq!(root.child("route").unwrap().text_at("Address"), Some("10.0.0.0"));
        assert_eq!(root.find("Empty").unwrap().text, "");
        assert!(parse("<a><b></a>").is_err());
    }
}
