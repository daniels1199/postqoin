use crate::block::Block;
use crate::state::WorldState;
use sled::Db;

pub struct ChainStorage {
    db: Db,
}

impl ChainStorage {
    pub fn open(path: &str) -> Result<Self, sled::Error> {
        let db = sled::open(path)?;
        Ok(Self { db })
    }

    pub fn save_block(&self, block: &Block) -> Result<(), Box<dyn std::error::Error>> {
        let blocks_tree = self.db.open_tree("blocks")?;
        let meta_tree = self.db.open_tree("meta")?;

        let height_key = block.header.height.to_be_bytes();
        let encoded = bincode::serialize(block)?;

        blocks_tree.insert(height_key, encoded)?;
        meta_tree.insert("tip_height", &height_key)?;
        meta_tree.insert("tip_hash", &block.header.hash())?;
        self.db.flush()?;
        Ok(())
    }

    pub fn get_block(&self, height: u64) -> Result<Option<Block>, Box<dyn std::error::Error>> {
        let blocks_tree = self.db.open_tree("blocks")?;
        if let Some(ivec) = blocks_tree.get(height.to_be_bytes())? {
            let block: Block = bincode::deserialize(&ivec)?;
            Ok(Some(block))
        } else {
            Ok(None)
        }
    }

    pub fn get_tip_height(&self) -> Result<Option<u64>, Box<dyn std::error::Error>> {
        let meta_tree = self.db.open_tree("meta")?;
        if let Some(ivec) = meta_tree.get("tip_height")? {
            let arr: [u8; 8] = ivec.as_ref().try_into()?;
            Ok(Some(u64::from_be_bytes(arr)))
        } else {
            Ok(None)
        }
    }

    pub fn save_state(&self, state: &WorldState) -> Result<(), Box<dyn std::error::Error>> {
        let meta_tree = self.db.open_tree("meta")?;
        let encoded = bincode::serialize(state)?;
        meta_tree.insert("world_state", encoded)?;
        self.db.flush()?;
        Ok(())
    }

    pub fn load_state(&self) -> Result<WorldState, Box<dyn std::error::Error>> {
        let meta_tree = self.db.open_tree("meta")?;
        if let Some(ivec) = meta_tree.get("world_state")? {
            let state: WorldState = bincode::deserialize(&ivec)?;
            Ok(state)
        } else {
            Ok(WorldState::default())
        }
    }
}
