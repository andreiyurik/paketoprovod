use serde::Serialize;

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    ArpRequest,
    ArpReply,
    ArpProbe,
    ArpAnnounce,
    DhcpDiscover,
    DhcpOffer,
    DhcpRequest,
    DhcpAck,
    DhcpOther,
    DnsQuery,
    DnsAnswer,
    DnsNxdomain,
    IcmpEchoRequest,
    IcmpEchoReply,
    TcpSyn,
    TcpSynAck,
    TcpHandshakeAck,
    TcpFin,
    TcpRst,
    TcpContinuation,
    HttpRequest,
    HttpRequestFragment,
    HttpResponse,
    HttpResponseFragment,
    TlsClientHello,
    TlsClientHelloFragment,
    TlsServerHello,
    TlsServerHelloFragment,
    TlsCertificate,
    TlsCertificateFragment,
    TlsApplicationData,
    TlsAlert,
}

impl Kind {
    #[cfg(test)]
    pub const ALL: [Kind; 32] = [
        Kind::ArpRequest,
        Kind::ArpReply,
        Kind::ArpProbe,
        Kind::ArpAnnounce,
        Kind::DhcpDiscover,
        Kind::DhcpOffer,
        Kind::DhcpRequest,
        Kind::DhcpAck,
        Kind::DhcpOther,
        Kind::DnsQuery,
        Kind::DnsAnswer,
        Kind::DnsNxdomain,
        Kind::IcmpEchoRequest,
        Kind::IcmpEchoReply,
        Kind::TcpSyn,
        Kind::TcpSynAck,
        Kind::TcpHandshakeAck,
        Kind::TcpFin,
        Kind::TcpRst,
        Kind::TcpContinuation,
        Kind::HttpRequest,
        Kind::HttpRequestFragment,
        Kind::HttpResponse,
        Kind::HttpResponseFragment,
        Kind::TlsClientHello,
        Kind::TlsClientHelloFragment,
        Kind::TlsServerHello,
        Kind::TlsServerHelloFragment,
        Kind::TlsCertificate,
        Kind::TlsCertificateFragment,
        Kind::TlsApplicationData,
        Kind::TlsAlert,
    ];

    pub fn is_fragment(self) -> bool {
        matches!(
            self,
            Kind::HttpRequestFragment
                | Kind::HttpResponseFragment
                | Kind::TlsClientHelloFragment
                | Kind::TlsServerHelloFragment
                | Kind::TlsCertificateFragment
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn serialized(kind: Kind) -> String {
        serde_json::to_value(kind).unwrap().as_str().unwrap().to_string()
    }

    #[test]
    fn req_kind_001_serialized_names_match_kinds_json() {
        let expected: Vec<String> =
            serde_json::from_str(include_str!("../kinds.json")).unwrap();
        let actual: Vec<String> = Kind::ALL.iter().map(|k| serialized(*k)).collect();
        assert_eq!(actual, expected);
    }

    #[test]
    fn req_kind_002_names_are_unique_snake_case() {
        let mut names: Vec<String> = Kind::ALL.iter().map(|k| serialized(*k)).collect();
        assert!(names
            .iter()
            .all(|n| n.chars().all(|c| c.is_ascii_lowercase() || c == '_')));
        names.sort();
        names.dedup();
        assert_eq!(names.len(), Kind::ALL.len());
    }
}
