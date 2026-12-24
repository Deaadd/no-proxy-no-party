use crate::{SafeResult,preferences::{read_json,write_json},help::articles};
use serde::{Serialize,Deserialize};
use std::path::Path;
const MAX:usize=50;
#[derive(Clone,Copy,Serialize,Deserialize,PartialEq,Eq,Debug)]#[serde(rename_all="lowercase")]
pub enum HistoryKind{Diagnostic,Speed,Geo,Compare,Protection}
#[derive(Clone,Serialize,Deserialize,Debug)]#[serde(rename_all="camelCase",deny_unknown_fields)]
pub struct HistoryEntry{pub kind:HistoryKind,pub checked_at:u64,pub ok:bool,pub latency_ms:Option<u64>,pub speed_mbps:Option<f64>,pub code:Option<String>}
#[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct HistoryFile{version:u32,entries:Vec<HistoryEntry>}
impl HistoryEntry{
    pub fn new(kind:HistoryKind,ok:bool,latency_ms:Option<u64>,speed_mbps:Option<f64>,code:Option<&str>)->Self{
        Self{kind,checked_at:std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs(),ok,
        latency_ms:latency_ms.filter(|n|*n<=300000),speed_mbps:speed_mbps.filter(|n|n.is_finite()&&*n>=0.0&&*n<=100000.0),
        code:code.filter(|c|articles().iter().any(|a|a.code==*c)).map(str::to_owned)}
    }
    fn valid(&self)->bool{self.latency_ms.is_none_or(|n|n<=300000)&&self.speed_mbps.is_none_or(|n|n.is_finite()&&n>=0.0&&n<=100000.0)&&self.code.as_deref().is_none_or(|c|articles().iter().any(|a|a.code==c))}
}
pub fn load_history(root:&Path)->SafeResult<Vec<HistoryEntry>>{match read_json::<HistoryFile>(root,"test-history.json",65536)?{None=>Ok(vec![]),Some(f) if f.version==1&&f.entries.len()<=MAX&&f.entries.iter().all(HistoryEntry::valid)=>Ok(f.entries),_=>Err("История проверок повреждена.".into())}}
pub fn save_history(root:&Path,entries:&[HistoryEntry])->SafeResult<()>{if entries.len()>MAX||!entries.iter().all(HistoryEntry::valid){return Err("Недопустимая история проверок.".into());}write_json(root,"test-history.json",&HistoryFile{version:1,entries:entries.to_vec()})}
pub fn push_history(history:&mut Vec<HistoryEntry>,entry:HistoryEntry){history.insert(0,entry);history.truncate(MAX);}
