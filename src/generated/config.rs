use serde::Deserialize;
#[derive(Deserialize, Clone, Debug)]
pub struct Rules0Config {
    #[serde(alias = "effect")]
    pub effect: String,
    #[serde(alias = "exceptTools")]
    pub except_tools: Option<String>,
    #[serde(alias = "name")]
    pub name: String,
    #[serde(alias = "scope")]
    pub scope: String,
    #[serde(alias = "tools")]
    pub tools: Option<String>,
}
#[derive(Deserialize, Clone, Debug)]
pub struct Claims0Config {
    #[serde(alias = "claim")]
    pub claim: Option<String>,
    #[serde(alias = "rules")]
    pub rules: Vec<Rules0Config>,
}
#[derive(Deserialize, Clone, Debug)]
pub struct Config {
    #[serde(alias = "claims")]
    pub claims: Vec<Claims0Config>,
    #[serde(alias = "enforcement")]
    pub enforcement: Option<String>,
    #[serde(alias = "rejectStatusCode")]
    pub reject_status_code: Option<i64>,
}
#[pdk::hl::entrypoint_flex_light]
fn init(abi: &dyn pdk::flex_abi::api::FlexAbi) -> Result<(), anyhow::Error> {
    abi.setup()?;
    Ok(())
}
