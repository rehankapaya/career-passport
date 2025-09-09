const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');

const UserSchema = new mongoose.Schema({
    username: {
        type: String,
        required: true,
        trim: true,
        minlength: 3,
        maxlength: 30
    },
    email: {
        type: String,
        required: true,
        unique: true,
        lowercase: true,
        match: [/^\w+([.-]?\w+)*@\w+([.-]?\w+)*(\.\w{2,3})+$/, 'Please enter a valid email']
    },
    password: {
        type: String,
        required: true,
        minlength: 6
    },
    
    // Security fields
    securityQuestion: {
        type: String,
        required: true,
    },
    securityAnswer: {
        type: String,
        required: true,
    },
    
    // Role management
    role: {
        type: String,
        enum: ["student", "graduate", "professional", "admin"],
        default: "student",
        required: true
    },
    isVerified: {
        type: Boolean,
        default: false
    },
    
    // Profile information
    bio: {
        type: String,
        default: "No description provided.",
        maxlength: 500
    },
    location: {
        type: String,
        default: "Pakistan"
    },
    image: { 
        type: String, 
        default: "/uploads/default-profile.jpg" 
    },
    
    // Education details
    education: [{
        institution: String,
        degree: String,
        fieldOfStudy: String,
        startDate: Date,
        endDate: Date,
        isCurrent: Boolean,
        description: String
    }],
    
    // Work experience
    workExperience: [{
        company: String,
        position: String,
        startDate: Date,
        endDate: Date,
        isCurrent: Boolean,
        description: String
    }],
    
    // Skills and interests
    skills: [String],
    interests: [String],
    
    // Session management
    lastLogin: {
        type: Date,
        default: Date.now
    },
    loginCount: {
        type: Number,
        default: 0
    },
    
    // Notifications
    notifications: [{
        message: String,
        type: String,
        isRead: { type: Boolean, default: false },
        createdAt: { type: Date, default: Date.now }
    }],
    
    // Account status
    status: {
        type: String,
        enum: ["active", "suspended", "deactivated"],
        default: "active"
    }
}, {
    timestamps: true
});

// Hash password before saving
UserSchema.pre('save', async function(next) {
    if (!this.isModified('password')) return next();
    this.password = await bcrypt.hash(this.password, 12);
    next();
});

// Compare password method
UserSchema.methods.comparePassword = async function(candidatePassword) {
    return await bcrypt.compare(candidatePassword, this.password);
};

module.exports = mongoose.model('User', UserSchema);