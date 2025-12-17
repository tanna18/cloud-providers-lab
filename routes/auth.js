const express = require('express');
const jwt = require('jsonwebtoken');
const User = require('./User');
const { authMiddleware, resetTokenUsage } = require('./middleware/auth');
const { 
  JWT_SECRET, 
  JWT_REFRESH_SECRET, 
  ACCESS_TOKEN_EXPIRY, 
  REFRESH_TOKEN_EXPIRY,
  MAX_TOKEN_USES 
} = require('./database');

const router = express.Router();

const generateTokens = (userId) => {
  const accessToken = jwt.sign(
    { userId, type: 'access' },
    JWT_SECRET,
    { expiresIn: ACCESS_TOKEN_EXPIRY }
  );

  const refreshToken = jwt.sign(
    { userId, type: 'refresh' },
    JWT_REFRESH_SECRET,
    { expiresIn: REFRESH_TOKEN_EXPIRY }
  );

  return { accessToken, refreshToken };
};

// Регистрация
const handleRegister = async (req, res) => {
  try {
    const { username, email, password } = req.body;

    const existingUser = await User.findOne({
      $or: [{ email }, { username }]
    });

    if (existingUser) {
      return res.status(400).json({
        success: false,
        message: 'User with this email or username already exists'
      });
    }

    const user = new User({
      username,
      email,
      password
    });

    await user.save();
    const { accessToken, refreshToken } = generateTokens(user._id);
    await user.updateRefreshToken(refreshToken);

    const response = {
      success: true,
      message: 'User registered successfully',
      data: {
        user: {
          id: user._id,
          username: user.username,
          email: user.email
        },
        accessToken,
        refreshToken,
        tokenInfo: {
          maxUses: MAX_TOKEN_USES,
          accessExpiry: ACCESS_TOKEN_EXPIRY,
          refreshExpiry: REFRESH_TOKEN_EXPIRY
        }
      }
    };

    if (res.json) {
      res.json(response);
    }
    return response;

  } catch (error) {
    console.error('Registration error:', error);
    const errorResponse = {
      success: false,
      message: 'Error during registration',
      error: error.message
    };

    if (res.status) {
      res.status(500).json(errorResponse);
    }
    return errorResponse;
  }
};

// Вход
const handleLogin = async (req, res) => {
  try {
    const { email, password } = req.body;

    const user = await User.findOne({ email, isActive: true });
    if (!user) {
      const errorResponse = {
        success: false,
        message: 'Invalid credentials'
      };
      if (res.status) {
        return res.status(401).json(errorResponse);
      }
      return errorResponse;
    }

    const isPasswordValid = await user.comparePassword(password);
    if (!isPasswordValid) {
      const errorResponse = {
        success: false,
        message: 'Invalid credentials'
      };
      if (res.status) {
        return res.status(401).json(errorResponse);
      }
      return errorResponse;
    }

    user.lastLogin = new Date();
    await user.save();

    const { accessToken, refreshToken } = generateTokens(user._id);
    await user.updateRefreshToken(refreshToken);

    const response = {
      success: true,
      message: 'Login successful',
      data: {
        user: {
          id: user._id,
          username: user.username,
          email: user.email,
          lastLogin: user.lastLogin
        },
        accessToken,
        refreshToken,
        tokenInfo: {
          maxUses: MAX_TOKEN_USES,
          accessExpiry: ACCESS_TOKEN_EXPIRY,
          refreshExpiry: REFRESH_TOKEN_EXPIRY
        }
      }
    };

    if (res.json) {
      res.json(response);
    }
    return response;

  } catch (error) {
    console.error('Login error:', error);
    const errorResponse = {
      success: false,
      message: 'Error during login',
      error: error.message
    };

    if (res.status) {
      res.status(500).json(errorResponse);
    }
    return errorResponse;
  }
};

// Express routes
router.post('/register', handleRegister);
router.post('/login', handleLogin);

// Обновление токенов
router.post('/refresh', async (req, res) => {
  try {
    const { refreshToken } = req.body;

    if (!refreshToken) {
      return res.status(401).json({
        success: false,
        message: 'Refresh token is required'
      });
    }

    const decoded = jwt.verify(refreshToken, JWT_REFRESH_SECRET);
    const user = await User.findOne({
      _id: decoded.userId,
      refreshToken: refreshToken,
      isActive: true
    });

    if (!user) {
      return res.status(401).json({
        success: false,
        message: 'Invalid refresh token'
      });
    }

    const { accessToken: newAccessToken, refreshToken: newRefreshToken } = generateTokens(user._id);
    await user.updateRefreshToken(newRefreshToken);

    res.json({
      success: true,
      message: 'Tokens refreshed successfully',
      data: {
        accessToken: newAccessToken,
        refreshToken: newRefreshToken,
        tokenInfo: {
          maxUses: MAX_TOKEN_USES,
          accessExpiry: ACCESS_TOKEN_EXPIRY,
          refreshExpiry: REFRESH_TOKEN_EXPIRY
        }
      }
    });

  } catch (error) {
    console.error('Token refresh error:', error);
    
    if (error.name === 'JsonWebTokenError') {
      return res.status(401).json({
        success: false,
        message: 'Invalid refresh token'
      });
    } else if (error.name === 'TokenExpiredError') {
      return res.status(401).json({
        success: false,
        message: 'Refresh token expired. Please login again.'
      });
    }

    res.status(500).json({
      success: false,
      message: 'Error refreshing tokens',
      error: error.message
    });
  }
});

// Выход
router.post('/logout', authMiddleware, resetTokenUsage, async (req, res) => {
  try {
    await User.findByIdAndUpdate(req.user._id, { refreshToken: null });
    res.json({
      success: true,
      message: 'Logout successful'
    });
  } catch (error) {
    console.error('Logout error:', error);
    res.status(500).json({
      success: false,
      message: 'Error during logout',
      error: error.message
    });
  }
});

// Профиль
router.get('/profile', authMiddleware, (req, res) => {
  res.json({
    success: true,
    message: 'Access to protected route successful',
    data: {
      user: {
        id: req.user?._id || null,
        username: req.user?.username || null,
        email: req.user?.email || null,
        lastLogin: req.user?.lastLogin || null
      },
      tokenUsage: {
        currentUses: req.token ? require('./middleware/auth').tokenTracker.getUsage(req.token).count : 0,
        maxUses: MAX_TOKEN_USES
      }
    }
  });
});

// Информация о токене
router.get('/token-info', authMiddleware, (req, res) => {
  const { tokenTracker } = require('./middleware/auth');
  const usage = tokenTracker.getUsage(req.token);
  const currentUses = usage?.count || 0;
  
  res.json({
    success: true,
    data: {
      token: req.token ? req.token.substring(0, 20) + '...' : null,
      usage: `${currentUses}/${MAX_TOKEN_USES}`,
      expiry: ACCESS_TOKEN_EXPIRY
    }
  });
});

// Экспорт handlers для Lambda
module.exports.handleRegister = handleRegister;
module.exports.handleLogin = handleLogin;
module.exports.router = router;