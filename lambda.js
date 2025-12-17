const AWS = require('aws-sdk');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const { v4: uuidv4 } = require('uuid');
const ACCESS_MAX_USES = 3;



const dynamodb = new AWS.DynamoDB.DocumentClient({
  region: "us-east-1",
  endpoint: "http://localstack:4566",
  accessKeyId: "test",
  secretAccessKey: "test",
});


const s3 = new AWS.S3({
  region: "us-east-1",
  endpoint: "http://localstack:4566",
  s3ForcePathStyle: true,
  signatureVersion: "v4",
  accessKeyId: "test",
  secretAccessKey: "test",
});

const LOG_BUCKET = 'auth-app-logs'; 

async function ensureBucketExists() {
  try {
    await s3.headBucket({ Bucket: LOG_BUCKET }).promise();
    console.log("S3 bucket OK:", LOG_BUCKET);
  } catch (e) {
    console.log("Bucket missing, creating:", LOG_BUCKET);
    await s3.createBucket({ Bucket: LOG_BUCKET }).promise();
  }
}
ensureBucketExists().catch(console.error);

const CONFIG = {
  JWT_SECRET: process.env.JWT_SECRET || 'fallback-secret',
  JWT_REFRESH_SECRET: process.env.JWT_REFRESH_SECRET || 'fallback-refresh-secret',
  ACCESS_TOKEN_EXPIRY: '15m',
  REFRESH_TOKEN_EXPIRY: '7d'
};

exports.handler = async (event) => {
  console.log('Full Event:', JSON.stringify(event, null, 2));
  console.log('Raw body:', event.body);  
  
  const headers = {
    'Content-Type': 'application/json',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET,POST,PUT,DELETE,OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type,Authorization,X-Amz-Date,X-Api-Key,X-Amz-Security-Token'
  };

  try {
    
    if (event.httpMethod === 'OPTIONS') {
      return {
        statusCode: 200,
        headers,
        body: ''
      };
    }

    
    let path = event.path || "";

   
    path = path.replace(/^\/restapis\/[^/]+\/[^/]+/, "");
    
    
    path = path.replace(/^\/_user_request_/, "");
    

    path = path.replace(/^\/prod/, "");
    
    console.log("Final normalized path:", path);
    

console.log("Final normalized path:", path);

    console.log('Clean path:', path); 

    const method = event.httpMethod;
    let body;
    try {
      body = event.body ? JSON.parse(event.body) : {};
      console.log('Parsed body:', body);  
    } catch (parseErr) {
      console.error('Body parse error:', parseErr);
      body = {};
    }

    let result;

    if (path === '/register' && method === 'POST') {
      result = await handleRegister(body);
    } else if (path === '/login' && method === 'POST') {
      result = await handleLogin(body);
    } else if (path === '/refresh' && method === 'POST') {
      result = await handleRefresh(body);
    } else if (path === '/profile' && method === 'GET') {
      result = await handleProfile(event.headers ? event.headers.Authorization : null);
    } 
   else if (path === '/logout' && method === 'POST') {
    result = await handleLogout(body);
  }
  else {
      result = {
        statusCode: 404,
        body: { success: false, message: 'Route not found, path was: ' + path } 
      };
    }

   
    return {
      statusCode: result.statusCode,
      headers,
      body: JSON.stringify(result.body || result)
    };

  } catch (error) {
    console.error('Lambda error:', error);
    return {
      statusCode: 500,
      headers,
      body: JSON.stringify({
        success: false,
        message: 'Internal server error',
        error: error.message
      })
    };
  }
};





async function handleRegister(body) {
  const { username, email, password } = body;
  await s3Log("REGISTER", { username, email });

  if (!username || !email || !password) {
    return {
      statusCode: 400,
      body: { success: false, message: 'All fields are required' }
    };
  }

  try {
    console.log('Register body:', body); 
    
    const existingUser = await dynamodb.query({
      TableName: 'Users',
      IndexName: 'EmailIndex',
      KeyConditionExpression: 'email = :email',
      ExpressionAttributeValues: { ':email': email }
    }).promise();

    console.log('Existing user query:', existingUser); 

    if (existingUser.Items && existingUser.Items.length > 0) {
      return {
        statusCode: 400,
        body: { success: false, message: 'User already exists' }
      };
    }

   
    const salt = await bcrypt.genSalt(12);
    const hashedPassword = await bcrypt.hash(password, salt);

    const userId = uuidv4();
    const user = {
      userId,
      username,
      email,
      password: hashedPassword,
      isActive: true,
      createdAt: new Date().toISOString(),
      lastLogin: new Date().toISOString()
    };

    // Сохранение в DynamoDB
    await dynamodb.put({
      TableName: 'Users',
      Item: user
    }).promise();

    console.log('User saved:', userId);  

    // Генерация токенов
    const accessToken = jwt.sign({ userId, type: 'access' }, CONFIG.JWT_SECRET, { expiresIn: CONFIG.ACCESS_TOKEN_EXPIRY });
    const refreshToken = jwt.sign({ userId, type: 'refresh' }, CONFIG.JWT_REFRESH_SECRET, { expiresIn: CONFIG.REFRESH_TOKEN_EXPIRY });

    // Сохранение refresh токена
    await dynamodb.put({
      TableName: 'RefreshTokens',
      Item: {
        tokenId: uuidv4(),
        userId,
        refreshToken,
        createdAt: new Date().toISOString(),
        expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString()
      }
    }).promise();

    await dynamodb.put({
      TableName: 'AccessTokenUsage',
      Item: {
        token: accessToken,
        maxUses: ACCESS_MAX_USES,
        usesLeft: ACCESS_MAX_USES,
        createdAt: new Date().toISOString()
      }
    }).promise();
    

    return {
      statusCode: 201,
      body: {
        success: true,
        message: 'User registered successfully',
        data: {
          user: {
            id: userId,
            username,
            email
          },
          accessToken,
          refreshToken
        }
      }
    };
  } catch (error) {
    console.error('Register error:', error);
    return {
      statusCode: 500,
      body: { success: false, message: 'Registration error', error: error.message }
    };
  }
}

// Логин 
async function handleLogin(body) {
  const { email, password } = body;
  await s3Log("LOGIN", { email });

  if (!email || !password) {
    return {
      statusCode: 400,
      body: { success: false, message: 'Email and password required' }
    };
  }

  try {
    console.log('Login body:', body); 
   
    const userResult = await dynamodb.query({
      TableName: 'Users',
      IndexName: 'EmailIndex',
      KeyConditionExpression: 'email = :email',
      ExpressionAttributeValues: { ':email': email }
    }).promise();

    const user = userResult.Items && userResult.Items[0];

    if (!user) {
      return {
        statusCode: 400,
        body: { success: false, message: 'User not found' }
      };
    }

    // Проверка пароля
    const isValidPassword = await bcrypt.compare(password, user.password);
    if (!isValidPassword) {
      return {
        statusCode: 401,
        body: { success: false, message: 'Invalid password' }
      };
    }

   
    const newLastLogin = new Date().toISOString();
    await dynamodb.update({
      TableName: 'Users',
      Key: { userId: user.userId },
      UpdateExpression: 'set lastLogin = :lastLogin',
      ExpressionAttributeValues: { ':lastLogin': newLastLogin }
    }).promise();

  
    const updatedUser = await dynamodb.get({
      TableName: 'Users',
      Key: { userId: user.userId }
    }).promise();

    // Генерация токенов
    const accessToken = jwt.sign({ userId: user.userId, type: 'access' }, CONFIG.JWT_SECRET, { expiresIn: CONFIG.ACCESS_TOKEN_EXPIRY });
    const refreshToken = jwt.sign({ userId: user.userId, type: 'refresh' }, CONFIG.JWT_REFRESH_SECRET, { expiresIn: CONFIG.REFRESH_TOKEN_EXPIRY });

    // Сохранение refresh токена
    await dynamodb.put({
      TableName: 'RefreshTokens',
      Item: {
        tokenId: uuidv4(),
        userId: user.userId,
        refreshToken,
        createdAt: new Date().toISOString(),
        expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString()
      }
    }).promise();

    await dynamodb.put({
      TableName: 'AccessTokenUsage',
      Item: {
        token: accessToken,
        maxUses: ACCESS_MAX_USES,
        usesLeft: ACCESS_MAX_USES,
        createdAt: new Date().toISOString()
      }
    }).promise();
    

    return {
      statusCode: 200,
      body: {
        success: true,
        message: 'Login successful',
        data: {
          user: {
            id: updatedUser.Item.userId,
            username: updatedUser.Item.username,
            email: updatedUser.Item.email,
            lastLogin: newLastLogin
          },
          accessToken,
          refreshToken
        }
      }
    };
  } catch (error) {
    console.error('Login error:', error);
    return {
      statusCode: 500,
      body: { success: false, message: 'Database error', error: error.message }
    };
  }
}


// Обновление токена
async function handleRefresh(body) {
  const { refreshToken } = body;
  

  if (!refreshToken) {
    return {
      statusCode: 400,
      body: { success: false, message: 'Refresh token required' }
    };
  }

  try {
    const decoded = jwt.verify(refreshToken, CONFIG.JWT_REFRESH_SECRET);
   
    // Проверка токена в DynamoDB
    const tokenResult = await dynamodb.query({
      TableName: 'RefreshTokens',
      IndexName: 'RefreshTokenIndex',
      KeyConditionExpression: 'refreshToken = :refreshToken',
      ExpressionAttributeValues: { ':refreshToken': refreshToken }
    }).promise();

    const tokenRecord = tokenResult.Items && tokenResult.Items[0];

    if (!tokenRecord) {
      return {
        statusCode: 401,
        body: { success: false, message: 'Invalid refresh token' }
      };
    }

    // Генерация новых токенов
    const newAccessToken = jwt.sign({ userId: decoded.userId, type: 'access' }, CONFIG.JWT_SECRET, { expiresIn: CONFIG.ACCESS_TOKEN_EXPIRY });
    const newRefreshToken = jwt.sign({ userId: decoded.userId, type: 'refresh' }, CONFIG.JWT_REFRESH_SECRET, { expiresIn: CONFIG.REFRESH_TOKEN_EXPIRY });

    // Обновление refresh токена
    await dynamodb.put({
      TableName: 'RefreshTokens',
      Item: {
        ...tokenRecord,
        refreshToken: newRefreshToken,
        createdAt: new Date().toISOString()
      }
    }).promise();
    await dynamodb.put({
      TableName: 'AccessTokenUsage',
      Item: {
        token: newAccessToken,
        maxUses: ACCESS_MAX_USES,
        usesLeft: ACCESS_MAX_USES,
        createdAt: new Date().toISOString()
      }
    }).promise();
    
    return {
      statusCode: 200,
      body: {
        success: true,
        message: 'Tokens refreshed successfully',
        data: {
          accessToken: newAccessToken,
          refreshToken: newRefreshToken
        }
      }
    };

  } catch (error) {
    console.error('Refresh error:', error);
    return {
      statusCode: 401,
      body: { success: false, message: 'Invalid refresh token' }
    };
  }
}
async function verifyAccessToken(token) {
 
  const revoked = await dynamodb.get({ TableName: 'RevokedTokens', Key: { token } }).promise();
  if (revoked.Item) return { ok:false, code:401, message:'Token has been revoked' };

  
  const usage = await dynamodb.get({ TableName:'AccessTokenUsage', Key:{ token } }).promise();
  if (!usage.Item) return { ok:false, code:401, message:'Token usage limit not found' };
  if (usage.Item.usesLeft <= 0) return { ok:false, code:401, message:'Token usage limit exceeded' };

 
  await dynamodb.update({
    TableName: 'AccessTokenUsage',
    Key: { token },
    UpdateExpression: 'SET usesLeft = usesLeft - :dec',
    ExpressionAttributeValues: { ':dec': 1 }
  }).promise();

  try {
    const decoded = jwt.verify(token, CONFIG.JWT_SECRET);
    return { ok:true, decoded };
  } catch (e) {
    return { ok:false, code:401, message:'Invalid token' };
  }
}

// Профиль 
async function handleProfile(authHeader) {
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return { statusCode: 401, body: { success: false, message: 'Authorization required' } };
  }

  const token = authHeader.replace('Bearer ', '');

  try {
  
    const revoked = await dynamodb.get({
      TableName: 'RevokedTokens',
      Key: { token }
    }).promise();

    if (revoked.Item) {
      return {
        statusCode: 401,
        body: { success: false, message: 'Token has been revoked' }
      };
    }

   
    const usageRecord = await dynamodb.get({
      TableName: 'AccessTokenUsage',
      Key: { token }
    }).promise();

    if (!usageRecord.Item) {
      return {
        statusCode: 401,
        body: { success: false, message: 'Token usage limit not found' }
      };
    }

    if (usageRecord.Item.usesLeft <= 0) {
      return {
        statusCode: 401,
        body: { success: false, message: 'Token usage limit exceeded' }
      };
    }

  
    await dynamodb.update({
      TableName: 'AccessTokenUsage',
      Key: { token },
      UpdateExpression: "SET usesLeft = usesLeft - :dec",
      ExpressionAttributeValues: { ":dec": 1 }
    }).promise();

    // Проверяем JWT
    const decoded = jwt.verify(token, CONFIG.JWT_SECRET);

    const userResult = await dynamodb.get({
      TableName: 'Users',
      Key: { userId: decoded.userId }
    }).promise();

    if (!userResult.Item) {
      return { statusCode: 404, body: { success: false, message: 'User not found' } };
    }

    return {
      statusCode: 200,
      body: {
        success: true,
        data: {
          user: {
            id: userResult.Item.userId,
            username: userResult.Item.username,
            email: userResult.Item.email,
            lastLogin: userResult.Item.lastLogin
          }
        }
      }
    };

  } catch (error) {
    console.error('Profile error:', error);
    return { statusCode: 401, body: { success: false, message: 'Invalid token' } };
  }
}

async function s3Log(eventType, payload) {
  try {
    const key = `${eventType}/${new Date().toISOString()}-${uuidv4()}.json`;

    await s3.putObject({
      Bucket: LOG_BUCKET,
      Key: key,
      Body: JSON.stringify({
        eventType,
        time: new Date().toISOString(),
        payload
      }),
      ContentType: "application/json"
    }).promise();

    console.log("S3 LOG:", key);
  } catch (err) {
    console.error("S3 log failed:", err.message);
  }
}





// Логаут: удаление refresh токена
// Логаут: удаление refresh токена + отзыв access токена
async function handleLogout(body) {
  const { refreshToken, accessToken } = body;

  if (!refreshToken || !accessToken) {
    return {
      statusCode: 400,
      body: { success: false, message: 'Refresh token and access token required' }
    };
  }

  try {
    // Удаляем refresh token
    const tokenQuery = await dynamodb.query({
      TableName: 'RefreshTokens',
      IndexName: 'RefreshTokenIndex',
      KeyConditionExpression: 'refreshToken = :rt',
      ExpressionAttributeValues: { ':rt': refreshToken }
    }).promise();

    const tokenRecord = tokenQuery.Items && tokenQuery.Items[0];

    if (tokenRecord) {
      await dynamodb.delete({
        TableName: 'RefreshTokens',
        Key: { tokenId: tokenRecord.tokenId }
      }).promise();
    }

    
    await dynamodb.put({
      TableName: 'RevokedTokens',
      Item: {
        token: accessToken,
        revokedAt: new Date().toISOString()
      }
    }).promise();

    return {
      statusCode: 200,
      body: { success: true, message: "Logged out successfully" }
    };

  } catch (error) {
    console.error('Logout error:', error);
    return {
      statusCode: 500,
      body: { success: false, message: 'Logout failed', error: error.message }
    };
  }
}

