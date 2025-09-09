const mongoose = require("mongoose");

const ConnectDB= async()=>{

await mongoose.connect(process.env.DBURI || "mongodb://localhost:27017/career_passport")
  .then(() => console.log('Connected!'))
  .catch(() => console.log('Not Connected!'))
}

module.exports=ConnectDB