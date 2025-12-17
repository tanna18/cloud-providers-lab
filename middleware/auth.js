const jwt = require('jsonwebtoken');
const User = require('../models/User');
const { JWT_SECRET, MAX_TOKEN_USES } = require('../config/database');

// Кэш для отслеживания использования токенов
const tokenUsageCache = new Map();

class TokenUsageTracker {
  constructor(maxUses) {
    this.maxUses = maxUses;
    this.usageMap = new Map();
  }

  incrementUsage(token) {
    if (!this.usageMap.has(token)) {
      this.usageMap.set(token, { count: 1, createdAt: Date.now() });
    } else {
      const usage = this.usageMap.get(token);
      usage.count += 1;
    }

    // Очистка старых записей (старше 24 часов)
    this.cleanup();
  }

  getUsage(token) {
    return this.usageMap.get(token) || { count: 0, createdAt: Date.now() };
  }

  isExceeded(token) {
    const usage = this.getUsage(token);
    return usage.count >= this.maxUses;
  }

  cleanup() {
    const twentyFourHoursAgo = Date.now() - 24 * 60 * 60 * 1000;
    for (const [token, usage] of this.usageMap.entries()) {
      if (usage.createdAt < twentyFourHoursAgo) {
        this.usageMap.delete(token);
      }
    }
  }

  resetUsage(token) {
    this.usageMap.delete(token);
  }
}

const tokenTracker = new TokenUsageTracker(MAX_TOKEN_USES);

const authMiddleware = async (req, res, next) => {
  try {
    const authHeader = req.header('Authorization');
    
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({
        success: false,
        message: 'Access denied. No token provided.'
      });
    }

    const token = authHeader.replace('Bearer ', '');

    // Проверка количества использований токена
    if (tokenTracker.isExceeded(token)) {
      return res.status(401).json({
        success: false,
        message: 'Token usage limit exceeded. Please refresh your token.'
      });
    }

    // Увеличиваем счетчик использования
    tokenTracker.incrementUsage(token);

    const decoded = jwt.verify(token, JWT_SECRET);
    
    // Проверяем существование пользователя
    const user = await User.findById(decoded.userId).select('-password');
    if (!user || !user.isActive) {
      return res.status(401).json({
        success: false,
        message: 'User not found or inactive.'
      });
    }

    req.user = user;
    req.token = token;
    next();
  } catch (error) {
    if (error.name === 'TokenExpiredError') {
      return res.status(401).json({
        success: false,
        message: 'Token expired. Please refresh your token.'
      });
    } else if (error.name === 'JsonWebTokenError') {
      return res.status(401).json({
        success: false,
        message: 'Invalid token.'
      });
    } else {
      console.error('Auth middleware error:', error);
      return res.status(500).json({
        success: false,
        message: 'Server error during authentication.'
      });
    }
  }
};

// Middleware для сброса счетчика использования токена (при обновлении)
const resetTokenUsage = (req, res, next) => {
  const oldToken = req.token;
  if (oldToken) {
    tokenTracker.resetUsage(oldToken);
  }
  next();
};

module.exports = {
  authMiddleware,
  resetTokenUsage,
  tokenTracker
};