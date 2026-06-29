import usermodel from "../models/user.model.js";
import crypto from "crypto";
import jwt from "jsonwebtoken";
import config from "../config/config.js";
import sessionModel from "../models/sessions.model.js";

export async function register(req, res) {
    const { username, email, password } = req.body;
    
    // 1. Check if user already exists
    const isalreadyregistered = await usermodel.findOne({
        $or: [
            { username },
            { email }
        ]
    });

    if (isalreadyregistered) {
        return res.status(409).json({
            message: "username or email already existed"
        });
    }
    
    // 2. Hash the user's password
    const hashedpassword = crypto.createHash("sha256").update(password).digest("hex");

    // 3. Create the User first (To get user._id)
    const user = await usermodel.create({
        username,
        email,
        password: hashedpassword
    });

    // 4. Generate Refresh Token
    const refreshtoken = jwt.sign(
        { id: user._id },
        config.JWT_SECRET,
        { expiresIn: "7d" }
    );

    // 5. Hash the Refresh Token for secure DB storage
    const refreshTokenHash = crypto.createHash("sha256").update(refreshtoken).digest("hex");

    // 6. Create the Session Document 
    const session = await sessionModel.create({
        userId: user._id,
        refreshTokenHash,
        ip: req.ip,
        userAgent: req.headers["user-agent"] || "Unknown Device"
    });

    // 7. Generate Access Token (Now securely including the session ID)
    const accesstoken = jwt.sign(
        { 
            id: user._id,
            session: session._id
        },
        config.JWT_SECRET,
        { expiresIn: "15m" }
    );

    // 8. Set Refresh Token in Cookie
    res.cookie("refreshToken", refreshtoken, {
        httpOnly: true,
        secure: false, // Set to true in production
        sameSite: "strict",
        maxAge: 7 * 24 * 60 * 60 * 1000
    });

    // 9. Send Successful Response
    return res.status(201).json({
        message: "User registered successfully",
        user: {
            username: user.username,
            email: user.email,
        },
        accesstoken
    });
}

export async function login(req,res){
    const {email,password} = req.body;
    const user = await usermodel.findOne({email})

    if(!user){
        res.status(401).json({
            message:"Invalid Credentials"
        })
    }
    const hashedPassword = crypto.createHash("sha256").update(password).digest("hex");

    const ispasswordValid= hashedPassword === user.password;

    if(!ispasswordValid){
        return res.status(401).json({
            message:"Invalid password"
        })
    }

    const refreshToken = jwt.sign({
        id:user._id
    },config.JWT_SECRET,{
        expiresIn:"7d"
    })

    const session = sessionModel.create({
        user:user._id,
        refreshtoken,
        ip:req.ip,
        userAgent:req.headers["user-agent"]
    })

    const accessToken = jwt.sign({
        id:user._id,
        sessionId:session._id
    },config.JWT_SECRET,
     {
    expiresIn:"15m"
    })
    res.cookie("refreshToken", refreshToken, {
    httpOnly: true,
    secure: true, // Production ke liye true rakhein (HTTPS required)
    sameSite: "strict",
    maxAge: 7 * 24 * 60 * 60 * 1000 // 7 days
    });

    res.status(200).json({
    message: "Logged in successfully",
    user: {
        username: user.username,
        email: user.email,
    },
    accessToken
    });


}

export async function getMe(req, res) {
    try {
        const token = req.headers.authorization?.split(" ")[1];

        if (!token) {
            return res.status(401).json({ message: "Access token required" });
        }
        
        const decoded = jwt.verify(token, config.JWT_SECRET);
        const user = await usermodel.findById(decoded.id);

        if (!user) {
            return res.status(404).json({ message: "User not found" });
        }

        return res.status(200).json({
            user: {
                username: user.username,
                email: user.email
            }
        });
    } catch (error) {
        return res.status(401).json({ message: "Invalid or expired access token" });
    }
}

export async function refreshToken(req, res) {
    try {
        const refreshToken = req.cookies.refreshToken;

        if (!refreshToken) {
            return res.status(401).json({
                message: "refresh token not found"
            });
        }
        
        const decoded = jwt.verify(refreshToken, config.JWT_SECRET);



        // session model

        const refreshTokenHash=crypto.createHash("sha256").update(refreshToken).digest("hex")
        const session = await sessionModel.findOne({
            refreshTokenHash,
            revoked:false // agar session revoked nhoi hai mtlab abhi user ne logut ya revoke nhi kiya hai 
        })
        if(!session){
            return res.status(401).json({
                message:"Invalid Refresh Token"

            })
        }



        const newrefreshToken = jwt.sign(
            { id: decoded.id },
            config.JWT_SECRET,
            { expiresIn: "7d" }
        );

        const newrefreshTokenhash = crypto.createHash("sha256").update(newRefreshToken).digest("hex");
        session.refreshTokenHash=newrefreshTokenhash;
        await session.save();



        res.cookie("refreshToken", newrefreshToken, {
            httpOnly: true,
            secure: false, 
            sameSite: "strict",
            maxAge: 7 * 24 * 60 * 60 * 1000
        });

        const accessToken = jwt.sign(
            { id: decoded.id },
            config.JWT_SECRET,
            { expiresIn: "15m" }
        );

        return res.status(200).json({
            message: "access token refreshed successfully",
            accessToken
        });
    } catch (error) {
        return res.status(403).json({ message: "Invalid or expired refresh token" });
    }
}

export async function logout(req,res){
    const refreshToken=req.cookies.refreshToken;
    if(!refreshToken){
        return res.status(400).json({
            message: "refresh token not found "
        })

    }
    const refreshTokenHash = crypto.createHash("sha256").update(refreshToken).digest("hex");

    const session = await sessionModel.findOne({
        refreshTokenHash,
        revoked:false
    })


    //await sessionModel.deleteOne({ userId: decoded.id, refreshTokenHash });


    if(!session){
        return res.status(400).json({
            message : "Invalid refresh Token"
        })
    }
    session.revoked=true;  // revoke kkrdo isko
    await session.save();

    res.clearCookie("refreshToken")

    res.status(200).json({
        message:"Logged Out Successfully"
    })

}

export async function logoutALL(req,res){
    const refreshToken = req.cookies.refreshToken;

    if(!refreshToken){
        return res.status(400).json({
            message:"Refresh Token Not Found"
        })
    }

    const decoded = jwt.verify(refreshToken,config.JWT_SECRET)
    
    await sessionModel.updateMany({
        user:decoded.id,
        revoked:false
    },{
        revoked:true
    })

    resolveSoa.clearCookie("refreshToken")

}