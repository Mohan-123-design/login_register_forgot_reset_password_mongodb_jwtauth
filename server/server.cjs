// ============================================================
// SERVER.CJS - Express Backend with JWT Authentication
// ============================================================
// 
// 📚 WHAT THIS FILE DOES:
// This is the "backend" of your app. It runs on Node.js and handles:
//   1. Connecting to MongoDB (your database)
//   2. Receiving HTTP requests from the frontend (React)
//   3. Registering new users (with hashed passwords)
//   4. Logging in users (verifying passwords + issuing JWT tokens)
//   5. Protecting certain routes so only logged-in users can access them
//
// 📚 WHY .cjs EXTENSION?
// Your package.json has "type": "module", which means .js files use 
// ES modules (import/export). But this server uses CommonJS (require/module.exports).
// The .cjs extension tells Node.js: "Treat this file as CommonJS."
//
// ============================================================

// ─────────────────────────────────────────────
// STEP 1: IMPORT DEPENDENCIES
// ─────────────────────────────────────────────
// 
// 📚 WHY require()?
// CommonJS uses require() to load packages. Each package is a tool:
//   - express    → Web framework (handles HTTP requests/responses)
//   - mongoose   → MongoDB ODM (talks to the database using JavaScript objects)
//   - cors       → Allows frontend (port 5173) to talk to backend (port 5000)
//   - bcryptjs   → Hashes passwords so they're not stored as plain text
//   - jsonwebtoken → Creates and verifies JWT tokens for authentication
//   - dotenv     → Loads environment variables from .env file
//
var express = require('express');
var mongoose = require('mongoose');
var cors = require('cors');
var bcrypt = require('bcryptjs');
var jwt = require('jsonwebtoken');
require('dotenv').config();

// ─────────────────────────────────────────────
// STEP 2: CONFIGURATION FROM ENVIRONMENT
// ─────────────────────────────────────────────
//
// 📚 WHY USE ENVIRONMENT VARIABLES?
// Hardcoding secrets (like JWT_SECRET) directly in code is dangerous.
// If you push to GitHub, anyone can see your secret key.
// Instead, we store them in a .env file (which is in .gitignore).
//
// process.env reads from the .env file (loaded by dotenv above).
// The "||" provides a fallback default if .env is missing.
//
var JWT_SECRET = process.env.JWT_SECRET || 'fallback-secret-change-me';
var MONGODB_URI = process.env.MONGODB_URI || 'mongodb://localhost:27017/aieducation';
var PORT = process.env.PORT || 5000;

// ─────────────────────────────────────────────
// STEP 3: CREATE EXPRESS APP & MIDDLEWARE
// ─────────────────────────────────────────────
//
// 📚 WHAT IS MIDDLEWARE?
// Middleware = functions that run BEFORE your route handlers.
// Think of it as a checkpoint/filter that every request passes through.
//
//   Request → [cors] → [json parser] → [your route handler] → Response
//
// - cors()         → Allows cross-origin requests (frontend ↔ backend)
// - express.json() → Parses JSON body from POST requests into req.body
//
var app = express();
app.use(cors());
app.use(express.json());

// ─────────────────────────────────────────────
// STEP 4: CONNECT TO MONGODB
// ─────────────────────────────────────────────
//
// 📚 WHAT IS MONGODB?
// MongoDB is a NoSQL database that stores data as "documents" (like JSON objects).
// Unlike SQL databases (MySQL, PostgreSQL), you don't use tables/rows — 
// you use "collections" of "documents".
//
// 📚 WHAT IS MONGOOSE?
// Mongoose is an ODM (Object Data Modeling) library. It lets you:
//   1. Define a "schema" (the shape of your data)
//   2. Create a "model" (a class to interact with the database)
//   3. Do CRUD operations: Create, Read, Update, Delete
//
// mongoose.connect() returns a Promise. We use .then() callbacks to 
// know when the connection succeeds or fails.
//
mongoose.connect(MONGODB_URI);

var db = mongoose.connection;
db.on('error', function () {
  console.log(' MongoDB connection error — is MongoDB running?');
  console.log('   Make sure to start MongoDB with: mongod');
});
db.once('open', function () {
  console.log(' Connected to MongoDB database');
});

// ─────────────────────────────────────────────
// STEP 5: DEFINE THE USER SCHEMA & MODEL
// ─────────────────────────────────────────────
//
// 📚 WHAT IS A SCHEMA?
// A schema defines the STRUCTURE of documents in a collection.
// It's like a blueprint: "A User must have firstName, lastName, email, password."
//
// 📚 WHAT IS A MODEL?
// A model is created FROM a schema. It gives you methods to:
//   - User.findOne()  → Find one document
//   - User.find()     → Find many documents
//   - new User()      → Create a new document
//   - user.save()     → Save to database
//
// The password stored here will be a HASHED version, not plain text.
//
var userSchema = new mongoose.Schema({
  firstName: String,
  lastName: String,
  email: String,
  password: String   // This stores the BCRYPT HASH, not the actual password
});

var User = mongoose.model('User', userSchema);

// ─────────────────────────────────────────────
// STEP 6: JWT AUTHENTICATION MIDDLEWARE
// ─────────────────────────────────────────────
//
// 📚 WHAT IS JWT (JSON Web Token)?
// JWT is a way to prove "I am logged in" without sending username/password 
// on every request. Here's the flow:
//
//   1. User logs in with email + password
//   2. Server verifies credentials → creates a JWT token
//   3. Server sends the token back to the frontend
//   4. Frontend stores the token (in localStorage)
//   5. For every future request, frontend sends: 
//      Authorization: Bearer <token>
//   6. Server verifies the token → allows or denies access
//
// 📚 WHAT'S INSIDE A JWT TOKEN?
// A JWT has 3 parts separated by dots: xxxxx.yyyyy.zzzzz
//   - Header:  Algorithm used (e.g., HS256)
//   - Payload: Data you stored (userId, email, expiry time)
//   - Signature: Cryptographic proof that the token wasn't tampered with
//
// 📚 WHY USE MIDDLEWARE FOR AUTH?
// Instead of checking the token inside EVERY route, we create one 
// reusable function. Then we just add it to any route that needs protection:
//
//   app.get('/api/profile', authenticateToken, handler)
//                           ↑ this runs FIRST
//
// If the token is invalid, the middleware sends a 401/403 error 
// and the handler never executes.
//
function authenticateToken(req, res, next) {
  // The token comes in the "Authorization" header
  // Format: "Bearer eyJhbGciOiJIUzI1NiIs..."
  var authHeader = req.headers['authorization'];

  // Extract the token part (after "Bearer ")
  var token = authHeader && authHeader.split(' ')[1];

  // If no token was provided, send 401 (Unauthorized)
  // 401 = "You didn't prove who you are"
  if (!token) {
    return res.status(401).json({
      success: false,
      message: 'Access denied. No token provided.'
    });
  }

  // Verify the token using our secret key
  // jwt.verify() checks:
  //   1. Is the signature valid? (not tampered with)
  //   2. Has the token expired? (we set expiresIn: '2h')
  //   3. Was it signed with OUR secret key?
  jwt.verify(token, JWT_SECRET, function (err, decoded) {
    if (err) {
      // 403 = "I know who you are, but you're not allowed"
      // This happens when the token is expired or invalid
      return res.status(403).json({
        success: false,
        message: 'Invalid or expired token.'
      });
    }

    // If verification succeeds, "decoded" contains the payload
    // we stored when creating the token (userId, email)
    // We attach it to req.user so route handlers can use it
    req.user = decoded;

    // next() passes control to the NEXT middleware or route handler
    // Without calling next(), the request would hang forever
    next();
  });
}

// ─────────────────────────────────────────────
// STEP 7: HELPER FUNCTION — Generate JWT Token
// ─────────────────────────────────────────────
//
// 📚 WHY A SEPARATE FUNCTION?
// We generate tokens in multiple places (login, register).
// Instead of duplicating code, we create one reusable function.
// This is called the DRY principle: Don't Repeat Yourself.
//
// 📚 WHAT IS jwt.sign()?
// jwt.sign(payload, secret, options) creates a new token.
//   - payload: Data to embed in the token (userId, email)
//   - secret:  The key used to sign it (only our server knows this)
//   - options: { expiresIn: '2h' } means the token dies after 2 hours
//
// After 2 hours, the token becomes invalid and the user must log in again.
//
function generateToken(user) {
  var payload = {
    userId: user._id,    // MongoDB's unique ID for this user
    email: user.email    // The user's email address
  };

  return jwt.sign(payload, JWT_SECRET, { expiresIn: '2h' });
}

// ─────────────────────────────────────────────
// STEP 8: ROUTE — POST /api/register
// ─────────────────────────────────────────────
//
// 📚 WHAT HAPPENS WHEN SOMEONE REGISTERS?
//
//   Frontend sends: { firstName, lastName, email, password }
//        ↓
//   1. Check if email already exists in database
//   2. If yes → return error
//   3. If no → HASH the password with bcrypt
//   4. Save the user with the HASHED password
//   5. Generate a JWT token (auto-login after registration)
//   6. Send back: { success, message, token, user }
//
// 📚 WHAT IS BCRYPT HASHING?
// Hashing = converting "MyPassword123" into something like 
// "$2a$10$X7jK..." that CANNOT be reversed back to the original.
//
// Even if a hacker steals your database, they can't see passwords!
//
// bcrypt.genSalt(10) → generates a random "salt" (extra randomness)
//   The number 10 = "cost factor" = how many rounds of processing.
//   Higher = more secure but slower. 10 is the standard.
//
// bcrypt.hash(password, salt) → combines password + salt → hash
//
// WHY SALT? Without salt, two users with the same password would 
// have the same hash. Salt makes every hash unique.
//
app.post('/api/register', function (req, res) {
  var firstName = req.body.firstName;
  var lastName = req.body.lastName;
  var email = req.body.email;
  var password = req.body.password;

  // Step 1: Check if user already exists
  User.findOne({ email: email }).then(function (existingUser) {
    if (existingUser) {
      return res.json({ success: false, message: 'This email is already registered' });
    }

    // Step 2: Generate a salt for bcrypt
    bcrypt.genSalt(10, function (err, salt) {
      if (err) {
        return res.status(500).json({ success: false, message: 'Server error during registration' });
      }

      // Step 3: Hash the password with the salt
      bcrypt.hash(password, salt, function (err, hashedPassword) {
        if (err) {
          return res.status(500).json({ success: false, message: 'Server error during registration' });
        }

        // Step 4: Create new user with HASHED password (NOT plain text!)
        var newUser = new User({
          firstName: firstName,
          lastName: lastName,
          email: email,
          password: hashedPassword  // ← This is the hash, not "MyPassword123"
        });

        // Step 5: Save to MongoDB
        newUser.save().then(function () {
          // Step 6: Generate JWT token (auto-login after registration)
          var token = generateToken(newUser);

          res.json({
            success: true,
            message: 'Registration successful',
            token: token,  // ← Frontend stores this
            user: {
              id: newUser._id,
              firstName: newUser.firstName,
              lastName: newUser.lastName,
              email: newUser.email
              // NOTE: We NEVER send the password back to the frontend!
            }
          });
        });
      });
    });
  });
});

// ─────────────────────────────────────────────
// STEP 9: ROUTE — POST /api/login
// ─────────────────────────────────────────────
//
// 📚 WHAT HAPPENS WHEN SOMEONE LOGS IN?
//
//   Frontend sends: { email, password }
//        ↓
//   1. Find user by email in database
//   2. If not found → return error
//   3. If found → compare submitted password with stored hash
//   4. If passwords don't match → return error
//   5. If they match → generate JWT token
//   6. Send back: { success, message, token, user }
//
// 📚 HOW DOES bcrypt.compare() WORK?
// You can't "un-hash" a password. So how do we check if it's correct?
//
// bcrypt.compare("MyPassword123", "$2a$10$X7jK...") does this:
//   1. Takes the submitted password: "MyPassword123"
//   2. Extracts the salt from the stored hash
//   3. Hashes "MyPassword123" with that same salt
//   4. Compares the NEW hash with the STORED hash
//   5. If they match → password is correct!
//
// This way, we NEVER need to know the original password.
//
app.post('/api/login', function (req, res) {
  var email = req.body.email;
  var password = req.body.password;

  // Step 1: Find the user by email
  User.findOne({ email: email }).then(function (user) {
    if (!user) {
      // Don't reveal whether the email exists or not (security best practice)
      return res.json({ success: false, message: 'Email id or password is incorrect' });
    }

    // Step 2: Compare submitted password with stored bcrypt hash
    bcrypt.compare(password, user.password, function (err, isMatch) {
      if (err) {
        return res.status(500).json({ success: false, message: 'Server error during login' });
      }

      if (!isMatch) {
        // Password doesn't match
        return res.json({ success: false, message: 'Email id or password is incorrect' });
      }

      // Step 3: Password matches! Generate a JWT token
      var token = generateToken(user);

      // Step 4: Send back the token and user info
      res.json({
        success: true,
        message: 'Login successful',
        token: token,
        user: {
          id: user._id,
          firstName: user.firstName,
          lastName: user.lastName,
          email: user.email
        }
      });
    });
  });
});

// ─────────────────────────────────────────────
// STEP 10: ROUTE — GET /api/profile (PROTECTED)
// ─────────────────────────────────────────────
//
// 📚 WHAT IS A PROTECTED ROUTE?
// A protected route requires a valid JWT token to access.
// Notice how we pass "authenticateToken" as the SECOND argument:
//
//   app.get('/api/profile', authenticateToken, handler)
//                           ↑ middleware runs first
//
// The request flow:
//   1. Request hits /api/profile
//   2. authenticateToken middleware runs
//   3. If token is valid → calls next() → handler runs
//   4. If token is invalid → sends 401/403 → handler NEVER runs
//
// req.user was set by authenticateToken middleware (the decoded JWT payload)
//
app.get('/api/profile', authenticateToken, function (req, res) {
  // req.user.userId was decoded from the JWT token
  User.findById(req.user.userId).then(function (user) {
    if (!user) {
      return res.status(404).json({ success: false, message: 'User not found' });
    }

    res.json({
      success: true,
      user: {
        id: user._id,
        firstName: user.firstName,
        lastName: user.lastName,
        email: user.email
        // Again, NEVER send the password!
      }
    });
  });
});

// ─────────────────────────────────────────────
// STEP 11: ROUTE — POST /api/check-email
// ─────────────────────────────────────────────
//
// This route checks if an email exists in the database.
// Used by the "Forgot Password" flow.
// No JWT needed here — user isn't logged in when they forgot their password!
//
app.post('/api/check-email', function (req, res) {
  var email = req.body.email;

  User.findOne({ email: email }).then(function (user) {
    if (user) {
      res.json({ found: true, message: 'Verification code has been sent to your email!' });
    } else {
      res.json({ found: false, message: 'This email is not registered' });
    }
  });
});

// ─────────────────────────────────────────────
// STEP 12: ROUTE — POST /api/reset-password
// ─────────────────────────────────────────────
//
// 📚 WHY HASH THE NEW PASSWORD TOO?
// When a user resets their password, we must hash the NEW password 
// before saving it. Otherwise, we'd store it as plain text — defeating 
// the whole purpose of bcrypt!
//
app.post('/api/reset-password', function (req, res) {
  var email = req.body.email;
  var newPassword = req.body.newPassword;

  User.findOne({ email: email }).then(function (user) {
    if (user) {
      // Hash the new password before saving
      bcrypt.genSalt(10, function (err, salt) {
        if (err) {
          return res.status(500).json({ success: false, message: 'Server error' });
        }

        bcrypt.hash(newPassword, salt, function (err, hashedPassword) {
          if (err) {
            return res.status(500).json({ success: false, message: 'Server error' });
          }

          user.password = hashedPassword;
          user.save().then(function () {
            res.json({ success: true, message: 'Password updated successfully' });
          });
        });
      });
    } else {
      res.json({ success: false, message: 'Email not found' });
    }
  });
});

// ─────────────────────────────────────────────
// STEP 13: START THE SERVER
// ─────────────────────────────────────────────
//
// 📚 WHAT DOES app.listen() DO?
// It starts the server and makes it listen for incoming HTTP requests 
// on the specified port (5000).
//
// After this runs, your server is accessible at: http://localhost:5000
// The Vite frontend (port 5173) sends API requests here via the proxy 
// configured in vite.config.js.
//
app.listen(PORT, function () {
  console.log('');
  console.log('🚀 Server is running on port ' + PORT);
  console.log('📡 API endpoints:');
  console.log('   POST /api/register     → Create new account');
  console.log('   POST /api/login        → Login & get JWT token');
  console.log('   GET  /api/profile      → Get user profile (protected)');
  console.log('   POST /api/check-email  → Check if email exists');
  console.log('   POST /api/reset-password → Reset password');
  console.log('');
});
