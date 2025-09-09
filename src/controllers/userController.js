const User = require('../models/userSchema');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const nodemailer = require('nodemailer');
const crypto = require('crypto');

// Demo data for testing
const demoUsers = [
  {
    username: 'student1',
    email: 'student1@example.com',
    password: 'password123',
    bio: 'Computer Science student',
    location: 'Lahore',
    securityQuestion: 'What is your mother\'s maiden name?',
    securityAnswer: 'Smith',
    role: 'student',
    education: [
      {
        institution: 'University of Lahore',
        degree: 'Bachelor',
        fieldOfStudy: 'Computer Science',
        startDate: new Date('2020-09-01'),
        endDate: new Date('2024-06-30'),
        description: 'Studying software development and algorithms'
      }
    ],
    skills: ['JavaScript', 'Node.js', 'React'],
    interests: ['Web Development', 'AI', 'Databases']
  },
  {
    username: 'graduate1',
    email: 'graduate1@example.com',
    password: 'password123',
    bio: 'Software Engineer',
    location: 'Karachi',
    securityQuestion: 'What was your first pet\'s name?',
    securityAnswer: 'Max',
    role: 'graduate',
    education: [
      {
        institution: 'NED University',
        degree: 'Bachelor',
        fieldOfStudy: 'Software Engineering',
        startDate: new Date('2016-09-01'),
        endDate: new Date('2020-06-30'),
        description: 'Focused on software development methodologies'
      }
    ],
    workExperience: [
      {
        company: 'Tech Solutions Inc.',
        position: 'Software Developer',
        startDate: new Date('2020-07-01'),
        currentlyWorking: true,
        description: 'Developing web applications using MERN stack'
      }
    ],
    skills: ['JavaScript', 'React', 'Node.js', 'MongoDB'],
    interests: ['Full-stack Development', 'Cloud Computing']
  }
];

// Configure email transporter (for OTP and password reset)
const transporter = nodemailer.createTransporter({
  service: 'gmail',
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS
  }
});

// Generate JWT Token
const generateToken = (id) => {
  return jwt.sign({ id }, process.env.JWT_SECRET, { expiresIn: '30d' });
};

// @desc    Register a new user
// @route   POST /api/users/register
// @access  Public
const registerUser = async (req, res) => {
  try {
    const { username, email, password, securityQuestion, securityAnswer, role } = req.body;

    // Check if user exists
    const userExists = await User.findOne({ email });
    if (userExists) {
      return res.status(400).json({ message: 'User already exists' });
    }

    // Hash password
    const salt = await bcrypt.genSalt(10);
    const hashedPassword = await bcrypt.hash(password, salt);
    
    // Hash security answer
    const hashedSecurityAnswer = await bcrypt.hash(securityAnswer, salt);

    // Create user
    const user = await User.create({
      username,
      email,
      password: hashedPassword,
      securityQuestion,
      securityAnswer: hashedSecurityAnswer,
      role: role || 'student',
      isVerified: false,
      verificationToken: crypto.randomBytes(20).toString('hex')
    });

    if (user) {
      // Send verification email
      const verificationUrl = `${req.protocol}://${req.get('host')}/api/users/verify-email/${user.verificationToken}`;
      
      const mailOptions = {
        from: process.env.EMAIL_USER,
        to: user.email,
        subject: 'Email Verification',
        html: `<p>Please click the following link to verify your email: <a href="${verificationUrl}">${verificationUrl}</a></p>`
      };

      await transporter.sendMail(mailOptions);

      res.status(201).json({
        _id: user._id,
        username: user.username,
        email: user.email,
        role: user.role,
        token: generateToken(user._id),
        message: 'User registered successfully. Please check your email for verification.'
      });
    } else {
      res.status(400).json({ message: 'Invalid user data' });
    }
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
};

// @desc    Authenticate a user
// @route   POST /api/users/login
// @access  Public
const loginUser = async (req, res) => {
  try {
    const { email, password } = req.body;

    // Check for user email
    const user = await User.findOne({ email });

    if (user && (await bcrypt.compare(password, user.password))) {
      if (!user.isVerified) {
        return res.status(401).json({ message: 'Please verify your email before logging in' });
      }

      res.json({
        _id: user._id,
        username: user.username,
        email: user.email,
        role: user.role,
        token: generateToken(user._id)
      });
    } else {
      res.status(401).json({ message: 'Invalid credentials' });
    }
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
};

// @desc    Verify email
// @route   GET /api/users/verify-email/:token
// @access  Public
const verifyEmail = async (req, res) => {
  try {
    const user = await User.findOne({ verificationToken: req.params.token });
    
    if (!user) {
      return res.status(400).json({ message: 'Invalid verification token' });
    }
    
    user.isVerified = true;
    user.verificationToken = undefined;
    await user.save();
    
    res.json({ message: 'Email verified successfully. You can now log in.' });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
};

// @desc    Forgot password - send reset email
// @route   POST /api/users/forgot-password
// @access  Public
const forgotPassword = async (req, res) => {
  try {
    const { email, securityAnswer } = req.body;
    
    const user = await User.findOne({ email });
    if (!user) {
      return res.status(404).json({ message: 'User not found' });
    }
    
    // Verify security answer
    const isSecurityAnswerValid = await bcrypt.compare(securityAnswer, user.securityAnswer);
    if (!isSecurityAnswerValid) {
      return res.status(401).json({ message: 'Incorrect security answer' });
    }
    
    // Generate reset token
    const resetToken = crypto.randomBytes(20).toString('hex');
    user.resetPasswordToken = resetToken;
    user.resetPasswordExpires = Date.now() + 3600000; // 1 hour
    
    await user.save();
    
    // Send reset email
    const resetUrl = `${req.protocol}://${req.get('host')}/api/users/reset-password/${resetToken}`;
    
    const mailOptions = {
      from: process.env.EMAIL_USER,
      to: user.email,
      subject: 'Password Reset',
      html: `<p>You requested a password reset. Click the following link to reset your password: <a href="${resetUrl}">${resetUrl}</a></p>
             <p>This link will expire in 1 hour.</p>`
    };
    
    await transporter.sendMail(mailOptions);
    
    res.json({ message: 'Password reset email sent' });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
};

// @desc    Reset password
// @route   POST /api/users/reset-password/:token
// @access  Public
const resetPassword = async (req, res) => {
  try {
    const { token } = req.params;
    const { password } = req.body;
    
    const user = await User.findOne({
      resetPasswordToken: token,
      resetPasswordExpires: { $gt: Date.now() }
    });
    
    if (!user) {
      return res.status(400).json({ message: 'Invalid or expired reset token' });
    }
    
    // Hash new password
    const salt = await bcrypt.genSalt(10);
    user.password = await bcrypt.hash(password, salt);
    user.resetPasswordToken = undefined;
    user.resetPasswordExpires = undefined;
    
    await user.save();
    
    res.json({ message: 'Password reset successfully' });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
};

// @desc    Get user profile
// @route   GET /api/users/profile
// @access  Private
const getUserProfile = async (req, res) => {
  try {
    const user = await User.findById(req.user._id).select('-password -securityAnswer');
    
    if (user) {
      res.json(user);
    } else {
      res.status(404).json({ message: 'User not found' });
    }
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
};

// @desc    Update user profile
// @route   PUT /api/users/profile
// @access  Private
const updateUserProfile = async (req, res) => {
  try {
    const user = await User.findById(req.user._id);
    
    if (user) {
      user.username = req.body.username || user.username;
      user.bio = req.body.bio || user.bio;
      user.location = req.body.location || user.location;
      
      if (req.body.education) {
        user.education = req.body.education;
      }
      
      if (req.body.workExperience) {
        user.workExperience = req.body.workExperience;
      }
      
      if (req.body.skills) {
        user.skills = req.body.skills;
      }
      
      if (req.body.interests) {
        user.interests = req.body.interests;
      }
      
      if (req.file) {
        user.image = req.file.path;
      }
      
      const updatedUser = await user.save();
      
      res.json({
        _id: updatedUser._id,
        username: updatedUser.username,
        email: updatedUser.email,
        role: updatedUser.role,
        bio: updatedUser.bio,
        location: updatedUser.location,
        education: updatedUser.education,
        workExperience: updatedUser.workExperience,
        skills: updatedUser.skills,
        interests: updatedUser.interests,
        image: updatedUser.image
      });
    } else {
      res.status(404).json({ message: 'User not found' });
    }
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
};

// @desc    Upload resume
// @route   POST /api/users/upload-resume
// @access  Private
const uploadResume = async (req, res) => {
  try {
    const user = await User.findById(req.user._id);
    
    if (user) {
      if (req.file) {
        user.resume = req.file.path;
        await user.save();
        
        res.json({ message: 'Resume uploaded successfully', resume: user.resume });
      } else {
        res.status(400).json({ message: 'No file uploaded' });
      }
    } else {
      res.status(404).json({ message: 'User not found' });
    }
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
};

// @desc    Get all users (for admin)
// @route   GET /api/users
// @access  Private/Admin
const getUsers = async (req, res) => {
  try {
    const users = await User.find({}).select('-password -securityAnswer');
    res.json(users);
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
};

// @desc    Create demo users for testing
// @route   POST /api/users/create-demo-users
// @access  Public
const createDemoUsers = async (req, res) => {
  try {
    // Delete existing demo users
    await User.deleteMany({
      email: { $in: demoUsers.map(user => user.email) }
    });
    
    // Create demo users
    for (let userData of demoUsers) {
      const salt = await bcrypt.genSalt(10);
      const hashedPassword = await bcrypt.hash(userData.password, salt);
      const hashedSecurityAnswer = await bcrypt.hash(userData.securityAnswer, salt);
      
      await User.create({
        ...userData,
        password: hashedPassword,
        securityAnswer: hashedSecurityAnswer,
        isVerified: true
      });
    }
    
    res.json({ message: 'Demo users created successfully' });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
};

module.exports = {
  registerUser,
  loginUser,
  verifyEmail,
  forgotPassword,
  resetPassword,
  getUserProfile,
  updateUserProfile,
  uploadResume,
  getUsers,
  createDemoUsers
};