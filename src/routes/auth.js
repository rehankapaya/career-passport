const express = require('express');
const jwt = require('jsonwebtoken');
const User = require('../models/userSchema');
const router = express.Router();

// Middleware to verify JWT token
const auth = async (req, res, next) => {
    try {
        const token = req.header('Authorization')?.replace('Bearer ', '');
        if (!token) {
            return res.status(401).json({ message: 'Access denied. No token provided.' });
        }

        const decoded = jwt.verify(token, process.env.JWT_SECRET || 'fallback_secret');
        const user = await User.findById(decoded.id).select('-password -securityAnswer');
        
        if (!user) {
            return res.status(401).json({ message: 'Token is not valid.' });
        }

        req.user = user;
        next();
    } catch (error) {
        res.status(401).json({ message: 'Token is not valid.' });
    }
};

// Register route
router.post('/register', async (req, res) => {
    try {
        const { username, email, password, securityQuestion, securityAnswer, role } = req.body;

        // Check if user already exists
        const existingUser = await User.findOne({ email });
        if (existingUser) {
            return res.status(400).json({ message: 'User already exists with this email.' });
        }

        // Create new user
        const user = new User({
            username,
            email,
            password,
            securityQuestion,
            securityAnswer,
            role: role || 'student'
        });

        await user.save();

        // Create token
        const token = jwt.sign(
            { id: user._id }, 
            process.env.JWT_SECRET || 'fallback_secret', 
            { expiresIn: '7d' }
        );

        // Return user without password and security answer
        const userResponse = await User.findById(user._id).select('-password -securityAnswer');
        
        res.status(201).json({
            message: 'User created successfully',
            token,
            user: userResponse
        });
    } catch (error) {
        res.status(500).json({ message: error.message });
    }
});

// Login route
router.post('/login', async (req, res) => {
    try {
        const { email, password } = req.body;

        // Find user
        const user = await User.findOne({ email });
        if (!user) {
            return res.status(400).json({ message: 'Invalid email or password.' });
        }

        // Check password
        const isMatch = await user.comparePassword(password);
        if (!isMatch) {
            return res.status(400).json({ message: 'Invalid email or password.' });
        }

        // Update last login and login count
        user.lastLogin = new Date();
        user.loginCount += 1;
        await user.save();

        // Create token
        const token = jwt.sign(
            { id: user._id }, 
            process.env.JWT_SECRET || 'fallback_secret', 
            { expiresIn: '7d' }
        );

        // Return user without password and security answer
        const userResponse = await User.findById(user._id).select('-password -securityAnswer');
        
        res.json({
            message: 'Login successful',
            token,
            user: userResponse
        });
    } catch (error) {
        res.status(500).json({ message: error.message });
    }
});

// Get user profile
router.get('/profile', auth, async (req, res) => {
    res.json(req.user);
});

// Update user profile
router.put('/profile', auth, async (req, res) => {
    try {
        const updates = req.body;
        const allowedUpdates = ['username', 'bio', 'location', 'education', 'workExperience', 'skills', 'interests', 'image'];
        const filteredUpdates = {};

        // Only allow certain fields to be updated
        Object.keys(updates).forEach(key => {
            if (allowedUpdates.includes(key)) {
                filteredUpdates[key] = updates[key];
            }
        });

        const user = await User.findByIdAndUpdate(
            req.user._id,
            filteredUpdates,
            { new: true, runValidators: true }
        ).select('-password -securityAnswer');

        res.json({ message: 'Profile updated successfully', user });
    } catch (error) {
        res.status(500).json({ message: error.message });
    }
});

// Forgot password - get security question
router.post('/forgot-password', async (req, res) => {
    try {
        const { email } = req.body;
        const user = await User.findOne({ email }).select('securityQuestion');
        
        if (!user) {
            return res.status(404).json({ message: 'User not found.' });
        }

        res.json({ securityQuestion: user.securityQuestion });
    } catch (error) {
        res.status(500).json({ message: error.message });
    }
});

// Reset password with security answer
router.post('/reset-password', async (req, res) => {
    try {
        const { email, securityAnswer, newPassword } = req.body;
        const user = await User.findOne({ email });
        
        if (!user) {
            return res.status(404).json({ message: 'User not found.' });
        }

        // Compare security answer (in a real app, you might want to hash this too)
        if (user.securityAnswer !== securityAnswer) {
            return res.status(400).json({ message: 'Incorrect security answer.' });
        }

        user.password = newPassword;
        await user.save();

        res.json({ message: 'Password reset successfully.' });
    } catch (error) {
        res.status(500).json({ message: error.message });
    }
});

// Get all users (admin only)
router.get('/users', auth, async (req, res) => {
    try {
        if (req.user.role !== 'admin') {
            return res.status(403).json({ message: 'Access denied. Admin only.' });
        }

        const users = await User.find().select('-password -securityAnswer');
        res.json(users);
    } catch (error) {
        res.status(500).json({ message: error.message });
    }
});

module.exports = router;