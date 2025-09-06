const express = require('express');
const crypto = require('crypto');
const app = express();
app.use(express.json());

const userDatabase = {};
const emailDatabase = {};
const rateLimiter = {};

const MAX_ATTEMPTS = 5;
const WINDOW_SECONDS = 10 * 60;

function hashPassword(password) {
    const sha256 = crypto.createHash('sha256');
    sha256.update(password, 'utf-8');
    return sha256.digest('base64');
}

app.post('/signup', (req, res) => {
    try {
        const { username, email, password } = req.body;
        const lowerCaseUsername = username.toLowerCase();
        const lowerCaseEmail = email.toLowerCase();

        if (userDatabase[lowerCaseUsername]) {
            return res.status(400).json({ error: "Username already exists." });
        }
        if (emailDatabase[lowerCaseEmail]) {
            return res.status(400).json({ error: "Email already exists." });
        }

        const hashedPassword = hashPassword(password);
        userDatabase[lowerCaseUsername] = {
            originalUsername: username,
            email: lowerCaseEmail,
            passwordHash: hashedPassword
        };
        emailDatabase[lowerCaseEmail] = true;
        
        return res.status(201).json({ message: "User created successfully!" });

    } catch (error) {
        return res.status(400).json({ error: "Invalid request format." });
    }
});

app.post('/login', (req, res) => {
    try {
        const { username, password } = req.body;
        const lowerCaseUsername = username.toLowerCase();

        const currentTime = Math.floor(Date.now() / 1000);
        if (!rateLimiter[lowerCaseUsername]) {
            rateLimiter[lowerCaseUsername] = [];
        }
        
        rateLimiter[lowerCaseUsername] = rateLimiter[lowerCaseUsername].filter(
            timestamp => timestamp > currentTime - WINDOW_SECONDS
        );

        if (rateLimiter[lowerCaseUsername].length >= MAX_ATTEMPTS) {
            return res.status(429).json({ error: "Too Many Requests." });
        }

        const user = userDatabase[lowerCaseUsername];
        if (user && user.passwordHash === hashPassword(password)) {
            rateLimiter[lowerCaseUsername] = [];
            return res.status(200).json({ message: "Login successful!" });
        } else {
            rateLimiter[lowerCaseUsername].push(currentTime);
            return res.status(401).json({ error: "Invalid username or password." });
        }

    } catch (error) {
        return res.status(400).json({ error: "Invalid request format." });
    }
});

const PORT = 3000;
app.listen(PORT, () => {
    console.log(`Server started on http://localhost:${PORT}`);
});

