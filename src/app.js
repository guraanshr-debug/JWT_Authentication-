import express from 'express';
import morgan from 'morgan';
import authRouter from './route/auth.route.js';
import cookieParser from 'cookie-parser';

const app = express();

app.use(express.json());
app.use(morgan("dev"));
app.use(cookieParser());

// 👇 ADD THIS LINE RIGHT HERE
app.use("/api/auth", authRouter);

export default app;
