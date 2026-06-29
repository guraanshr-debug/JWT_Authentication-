import mongoose from "mongoose";

const userschema =  new mongoose.Schema({
    username:{
        type:String,
        required:[true,"Username is reqd"],
        unique:[true,"username must be unique"]
    },
    email:{
        type:String,
        required:[true,"Email is reqd "],
        unique:[true,"email be unique"]
    },
    password:{
        type:String,
        required:true
    }
})
const usermodel = mongoose.model("user",userschema);

export default usermodel;