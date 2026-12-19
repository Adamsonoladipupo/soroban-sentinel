use proptest::prelude::*;
use sentinel_core::adapters::{parse_key_expr, MAX_KEY_EXPR_DEPTH, MAX_KEY_EXPR_LEN};
use stellar_xdr::curr::{Limits, ReadXdr, ScVal, WriteXdr};

fn valid() -> impl Strategy<Value = String> {
    prop_oneof![
        "sym:[a-zA-Z0-9_]{1,32}",
        "bytes:([a-f0-9]{2}){1,16}",
        any::<u128>().prop_map(|n| format!("u128:{n}")),
        any::<i64>().prop_map(|n| format!("i64:{n}")),
        any::<bool>().prop_map(|b| format!("bool:{b}")),
    ]
    .prop_recursive(4, 16, 2, |item| {
        prop::collection::vec(item, 1..=2).prop_map(|items| format!("vec[{}]", items.join(", ")))
    })
}

fn malformed() -> impl Strategy<Value = String> {
    prop_oneof![
        valid().prop_map(|expr| format!("vec[{expr}")),
        "bytes:[g-z]{1,10}",
        "u128:-[1-9][0-9]*",
        "sym:[A-Z]{33,50}"
    ]
}

fn nested(depth: usize) -> String {
    format!("{}sym:a{}", "vec[".repeat(depth), "]".repeat(depth))
}

proptest! {
 #![proptest_config(ProptestConfig::with_cases(1000))]
 #[test]
 fn arbitrary_input_is_safe(input in any::<String>()){
   let _ = parse_key_expr(&input);
 }
 #[test]
 fn invalid_syntax_is_rejected(input in malformed()){
   prop_assert!(parse_key_expr(&input).is_err());
 }
 #[test]
 fn xdr_round_trip(input in valid()){
   let value=parse_key_expr(&input).unwrap();
   let encoded=value.to_xdr(Limits::none()).unwrap();
   let decoded=ScVal::from_xdr(&encoded,Limits::none()).unwrap();
   prop_assert_eq!(&decoded,&value);
   prop_assert_eq!(decoded.to_xdr(Limits::none()).unwrap(),encoded);
   prop_assert_eq!(parse_key_expr(&input).unwrap(),value);
 }
 #[test]
 fn depth_guard(depth in MAX_KEY_EXPR_DEPTH+1..=(MAX_KEY_EXPR_LEN-5)/5){
   let error=parse_key_expr(&nested(depth)).unwrap_err();
   prop_assert!(error.to_string().contains("maximum nesting depth"));
 }
}

#[test]
fn nesting_boundary() {
    assert!(parse_key_expr(&nested(MAX_KEY_EXPR_DEPTH)).is_ok());
    assert!(parse_key_expr(&nested(MAX_KEY_EXPR_DEPTH + 1)).is_err());
    assert!(parse_key_expr(&nested(10000)).is_err());
}
