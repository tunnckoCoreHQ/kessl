use kessl_core::api::{pairing_url, split_pairing_url};

#[test]
fn a_pairing_url_keeps_the_code_after_the_hash() {
    let cases = [
        ("http://192.168.1.10:7377", "http://192.168.1.10:7377/#0011"),
        (
            "http://192.168.1.10:7377/",
            "http://192.168.1.10:7377/#0011",
        ),
        (
            " https://kessl.example.com// ",
            "https://kessl.example.com/#0011",
        ),
    ];

    for (address, url) in cases {
        assert_eq!(pairing_url(address, "0011"), url);
        assert_eq!(
            split_pairing_url(url),
            Some((address.trim().trim_end_matches('/'), "0011"))
        );
    }
}

#[test]
fn a_text_that_is_no_pairing_url_of_an_http_address_splits_to_nothing() {
    for text in [
        "http://192.168.1.10:7377",
        "http://192.168.1.10:7377/#",
        "ftp://192.168.1.10/#0011",
        "0011",
    ] {
        assert_eq!(split_pairing_url(text), None, "{text}");
    }
}
