//! Apple's property lists in XML (a .mobileconfig's), read: dict, array, string, data
//! (base64), integer, real, true, false, date. A signed profile (CMS around the XML) is read by
//! its XML.
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Dict(BTreeMap<String, Value>),
    Array(Vec<Value>),
    String(String),
    Data(Vec<u8>),
    Integer(i64),
    Real(f64),
    Bool(bool),
    Date(String),
}

impl Value {
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Dict(dict) => dict.get(key),
            _ => None,
        }
    }

    pub fn str(&self, key: &str) -> Option<&str> {
        match self.get(key)? {
            Value::String(text) => Some(text),
            _ => None,
        }
    }

    pub fn int(&self, key: &str) -> Option<i64> {
        match self.get(key)? {
            Value::Integer(n) => Some(*n),
            Value::Bool(b) => Some(*b as i64),
            Value::String(text) => text.trim().parse().ok(),
            _ => None,
        }
    }

    pub fn data(&self, key: &str) -> Option<&[u8]> {
        match self.get(key)? {
            Value::Data(bytes) => Some(bytes),
            _ => None,
        }
    }

    pub fn array(&self, key: &str) -> &[Value] {
        match self.get(key) {
            Some(Value::Array(items)) => items,
            _ => &[],
        }
    }
}

struct Reader<'a> {
    text: &'a str,
    at: usize,
}

pub fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let Some(end) = rest.find(';') else { break };
        let entity = &rest[1..end];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ if entity.starts_with("#x") => u32::from_str_radix(&entity[2..], 16).ok().and_then(char::from_u32),
            _ if entity.starts_with('#') => entity[1..].parse().ok().and_then(char::from_u32),
            _ => None,
        };
        match decoded {
            Some(c) => {
                out.push(c);
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

impl Reader<'_> {
    /// The next tag: (name, closing, self-closing), past comments and declarations.
    fn tag(&mut self) -> Result<(String, bool, bool), String> {
        loop {
            let start = self.text[self.at..].find('<').ok_or("the property list ends early")? + self.at;
            let rest = &self.text[start..];
            if rest.starts_with("<!--") {
                self.at = start + rest.find("-->").ok_or("a comment that does not end")? + 3;
                continue;
            }
            if rest.starts_with("<?") || rest.starts_with("<!") {
                self.at = start + rest.find('>').ok_or("a declaration that does not end")? + 1;
                continue;
            }
            let end = rest.find('>').ok_or("a tag that does not end")?;
            let inner = &rest[1..end];
            self.at = start + end + 1;
            let closing = inner.starts_with('/');
            let self_closing = inner.ends_with('/');
            let name = inner.trim_start_matches('/').trim_end_matches('/').split_whitespace().next().unwrap_or("").to_string();
            return Ok((name, closing, self_closing));
        }
    }

    /// The text up to the closing tag `name`.
    fn text_until(&mut self, name: &str) -> Result<String, String> {
        let close = format!("</{name}>");
        let end = self.text[self.at..].find(&close).ok_or_else(|| format!("<{name}> is not closed"))? + self.at;
        let text = unescape(&self.text[self.at..end]);
        self.at = end + close.len();
        Ok(text)
    }

    fn value(&mut self, opened: (String, bool, bool)) -> Result<Value, String> {
        let (name, closing, self_closing) = opened;
        if closing {
            return Err(format!("</{name}> where a value was expected"));
        }
        let empty = |v: Value| Ok(v);
        match name.as_str() {
            "true" => empty(Value::Bool(true)),
            "false" => empty(Value::Bool(false)),
            "string" if self_closing => empty(Value::String(String::new())),
            "data" if self_closing => empty(Value::Data(Vec::new())),
            "dict" if self_closing => empty(Value::Dict(BTreeMap::new())),
            "array" if self_closing => empty(Value::Array(Vec::new())),
            "string" => Ok(Value::String(self.text_until("string")?)),
            "date" => Ok(Value::Date(self.text_until("date")?)),
            "integer" => {
                let text = self.text_until("integer")?;
                text.trim().parse().map(Value::Integer).map_err(|_| format!("<integer>{text}</integer> is not a number"))
            }
            "real" => {
                let text = self.text_until("real")?;
                text.trim().parse().map(Value::Real).map_err(|_| format!("<real>{text}</real> is not a number"))
            }
            "data" => {
                let text: String = self.text_until("data")?.chars().filter(|c| !c.is_whitespace()).collect();
                super::base64_decode(&text).map(Value::Data).ok_or_else(|| "<data> that is not base64".to_string())
            }
            "array" => {
                let mut items = Vec::new();
                loop {
                    let tag = self.tag()?;
                    if tag.1 && tag.0 == "array" {
                        return Ok(Value::Array(items));
                    }
                    items.push(self.value(tag)?);
                }
            }
            "dict" => {
                let mut dict = BTreeMap::new();
                loop {
                    let tag = self.tag()?;
                    if tag.1 && tag.0 == "dict" {
                        return Ok(Value::Dict(dict));
                    }
                    if tag.0 != "key" || tag.1 {
                        return Err(format!("<{}> where a <key> was expected in a <dict>", tag.0));
                    }
                    let key = if tag.2 { String::new() } else { self.text_until("key")? };
                    let value = self.tag()?;
                    dict.insert(key, self.value(value)?);
                }
            }
            other => Err(format!("<{other}> is not a property list value")),
        }
    }
}

/// The property list in `text` (the first <plist>).
pub fn parse(text: &str) -> Result<Value, String> {
    let start = text.find("<plist").ok_or("no <plist> in it")?;
    let mut reader = Reader { text, at: start };
    let (name, _, _) = reader.tag()?;
    if name != "plist" {
        return Err("no <plist> in it".into());
    }
    let tag = reader.tag()?;
    reader.value(tag)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_profile() {
        let text = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <!-- a comment -->
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>IKEv2</key>
      <dict>
        <key>RemoteAddress</key><string>vpn.example.com</string>
        <key>ExtendedAuthEnabled</key><integer>1</integer>
        <key>AuthName</key><string>a&amp;b &#x41;</string>
        <key>Empty</key><string/>
      </dict>
      <key>PayloadContent</key>
      <data>
        AAEC
        Aw==
      </data>
      <key>On</key><true/>
    </dict>
  </array>
  <key>PayloadVersion</key><integer>1</integer>
</dict>
</plist>"#;
        let plist = parse(text).unwrap();
        let payload = &plist.array("PayloadContent")[0];
        let ike = payload.get("IKEv2").unwrap();
        assert_eq!(ike.str("RemoteAddress"), Some("vpn.example.com"));
        assert_eq!(ike.int("ExtendedAuthEnabled"), Some(1));
        assert_eq!(ike.str("AuthName"), Some("a&b A"));
        assert_eq!(ike.str("Empty"), Some(""));
        assert_eq!(payload.data("PayloadContent"), Some(&[0u8, 1, 2, 3][..]));
        assert_eq!(payload.int("On"), Some(1));
        assert_eq!(plist.int("PayloadVersion"), Some(1));
        assert!(parse("<plist><dict><key>a</key></dict></plist>").is_err());
    }
}
