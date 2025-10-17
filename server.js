const express = require('express');
const mongoose = require('mongoose');
const dotenv = require('dotenv');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
//const nodemailer = require('nodemailer');
const User = require('./models/User');
const sgMail = require('@sendgrid/mail');

sgMail.setApiKey(process.env.SENDGRID_API_KEY);

dotenv.config();
const app = express();
app.use(cors());
app.use(express.json());

mongoose.connect(process.env.MONGO_URI).then(() => console.log('MongoDB Connected')).catch(err => console.log(err));



app.post('/api/auth/register', async (req, res) => {
    try {
        const { email, password } = req.body;
        const existingUser = await User.findOne({ email });
        if (existingUser) {
            return res.status(400).json({ error: 'Email already exists.' });
        }
        
        const otp = Math.floor(1000 + Math.random() * 9000).toString();
        
        const newUser = new User({ email, password, otp });
        await newUser.save();
        
        res.status(201).json({ message: 'User registered successfully!' });
    } catch (error) {
        res.status(500).json({ error: 'Server error during registration.' });
    }
});

app.post('/api/auth/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        const user = await User.findOne({ email });
        if (!user || !(await bcrypt.compare(password, user.password))) {
            return res.status(401).json({ error: 'Invalid credentials.' });
        }
        const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET, { expiresIn: '1d' });
        res.status(200).json({ token });
    } catch (error) {
        res.status(500).json({ error: 'Server error during login.' });
    }
});

app.post('/api/auth/send-reset-otp', async (req, res) => {
    // --- Start of Debugging Block ---
    console.log('--- "send-reset-otp" endpoint was hit ---');
    console.log('Timestamp:', new Date().toISOString());
    
    // Log the entire request body to see what data is arriving
    console.log('Received request body:', req.body);
    
    const { email } = req.body;
    if (!email) {
        console.error('Error: Email is missing from the request body.');
        return res.status(400).json({ error: 'Email is required.' });
    }
    console.log(`Searching for user with email: "${email}"`);
    // --- End of Debugging Block ---

    try {
        const user = await User.findOne({ email });
        if (!user) {
            return res.status(404).json({ error: 'User with this email does not exist.' });
        }

        // 👇 THIS IS THE NEW EMAIL SENDING LOGIC
        const msg = {
            to: user.email, // The recipient from the database
            from: process.env.VERIFIED_SENDER, // Your verified sender email from SendGrid
            subject: 'Your Password Reset OTP',
            text: `Your 4-digit OTP for password reset is: ${user.otp}`,
        };

        await sgMail.send(msg); // Send the email using SendGrid

        res.status(200).json({ message: 'OTP sent to your email.' });
    } catch (error) {
        console.error('Error sending email with SendGrid:', error);
        if (error.response) {
            console.error(error.response.body)
        }
        res.status(500).json({ error: 'A server error occurred while sending the OTP.' });
    }
});

app.post('/api/auth/reset-password', async (req, res) => {
    try {
        const { email, otp, password } = req.body;
        const user = await User.findOne({ email });

        if (!user) {
            return res.status(404).json({ error: 'User not found.' });
        }
        
        if (user.otp !== otp) {
            return res.status(400).json({ error: 'Invalid OTP.' });
        }
        
        user.password = password;
        await user.save();
        
        res.status(200).json({ message: 'Password has been reset successfully.' });
    } catch (error) {
        res.status(500).json({ error: 'Server error during password reset.' });
    }
});

const PORT = process.env.PORT || 5001;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));