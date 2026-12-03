const https = require('https');
const http = require('http');
const querystring = require('querystring');
const socialConfig = require('../config/social-auth');

const socialTokens = new Map();
const loginAttempts = new Map();

function request(url, options = {}) {
    return new Promise((resolve, reject) => {
        const isHttps = url.startsWith('https://');
        const protocol = isHttps ? https : http;
        
        const req = protocol.request(url, options, (res) => {
            let data = '';
            res.on('data', (chunk) => {
                data += chunk;
            });
            res.on('end', () => {
                try {
                    const contentType = res.headers['content-type'];
                    if (contentType && contentType.includes('application/json')) {
                        resolve(JSON.parse(data));
                    } else {
                        resolve(querystring.parse(data));
                    }
                } catch {
                    resolve(data);
                }
            });
        });
        
        req.on('error', reject);
        
        if (options.body) {
            req.write(options.body);
        }
        req.end();
    });
}

async function getAccessToken(provider, code) {
    const providerConfig = socialConfig.providers[provider];
    if (!providerConfig) {
        throw new Error('不支持的登录方式');
    }
    
    const params = {
        client_id: providerConfig.clientId,
        client_secret: providerConfig.clientSecret,
        code: code,
        grant_type: 'authorization_code',
        redirect_uri: providerConfig.redirectUri
    };
    
    const url = `${providerConfig.tokenUrl}?${querystring.stringify(params)}`;
    
    const response = await request(url, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/x-www-form-urlencoded'
        }
    });
    
    if (!response.access_token) {
        throw new Error('获取访问令牌失败');
    }
    
    return response;
}

async function getUserInfo(provider, accessToken, openid = null) {
    const providerConfig = socialConfig.providers[provider];
    if (!providerConfig) {
        throw new Error('不支持的登录方式');
    }
    
    let url = '';
    let options = {};
    
    switch (provider) {
        case 'wechat':
            url = `${providerConfig.userInfoUrl}?access_token=${accessToken}&openid=${openid}&lang=zh_CN`;
            break;
        case 'qq':
            url = `${providerConfig.userInfoUrl}?access_token=${accessToken}&oauth_consumer_key=${providerConfig.clientId}&openid=${openid}`;
            break;
        case 'weibo':
            url = `${providerConfig.userInfoUrl}?access_token=${accessToken}&uid=${openid}`;
            break;
        case 'google':
            url = `${providerConfig.userInfoUrl}?access_token=${accessToken}`;
            break;
        case 'facebook':
            url = `${providerConfig.userInfoUrl}?access_token=${accessToken}&fields=id,name,email,picture`;
            break;
        default:
            throw new Error('不支持的登录方式');
    }
    
    const response = await request(url);
    return normalizeUserInfo(provider, response);
}

function normalizeUserInfo(provider, rawInfo) {
    const info = {
        provider: provider,
        providerId: null,
        username: null,
        nickname: null,
        avatar: null,
        email: null,
        gender: null
    };
    
    switch (provider) {
        case 'wechat':
            info.providerId = rawInfo.openid;
            info.nickname = rawInfo.nickname;
            info.avatar = rawInfo.headimgurl;
            info.gender = rawInfo.sex === 1 ? 'male' : 'female';
            break;
        case 'qq':
            info.providerId = rawInfo.openid;
            info.nickname = rawInfo.nickname;
            info.avatar = rawInfo.figureurl_qq_2 || rawInfo.figureurl_qq_1;
            break;
        case 'weibo':
            info.providerId = rawInfo.idstr;
            info.nickname = rawInfo.screen_name;
            info.avatar = rawInfo.avatar_large;
            info.gender = rawInfo.gender === 'm' ? 'male' : 'female';
            break;
        case 'google':
            info.providerId = rawInfo.sub;
            info.nickname = rawInfo.name;
            info.avatar = rawInfo.picture;
            info.email = rawInfo.email;
            break;
        case 'facebook':
            info.providerId = rawInfo.id;
            info.nickname = rawInfo.name;
            info.avatar = rawInfo.picture?.data?.url;
            info.email = rawInfo.email;
            break;
    }
    
    info.username = `${provider}_${info.providerId}`;
    return info;
}

function generateToken() {
    return Math.random().toString(36).substring(2, 15) + Math.random().toString(36).substring(2, 15);
}

function generateRefreshToken() {
    return Math.random().toString(36).substring(2, 20) + Date.now().toString(36);
}

function createSession(userInfo) {
    const token = generateToken();
    const refreshToken = generateRefreshToken();
    const expiresAt = Date.now() + socialConfig.session.tokenExpireHours * 3600 * 1000;
    
    const session = {
        token,
        refreshToken,
        expiresAt,
        userInfo,
        createdAt: Date.now()
    };
    
    socialTokens.set(token, session);
    socialTokens.set(refreshToken, session);
    
    return session;
}

function validateToken(token) {
    const session = socialTokens.get(token);
    if (!session) {
        return null;
    }
    
    if (Date.now() > session.expiresAt) {
        socialTokens.delete(token);
        socialTokens.delete(session.refreshToken);
        return null;
    }
    
    return session;
}

function refreshSession(refreshToken) {
    const session = socialTokens.get(refreshToken);
    if (!session) {
        return null;
    }
    
    socialTokens.delete(session.token);
    socialTokens.delete(refreshToken);
    
    return createSession(session.userInfo);
}

function invalidateSession(token) {
    const session = socialTokens.get(token);
    if (session) {
        socialTokens.delete(token);
        socialTokens.delete(session.refreshToken);
        return true;
    }
    return false;
}

function checkLoginAttempts(ip) {
    const attempts = loginAttempts.get(ip) || { count: 0, lastAttempt: 0 };
    
    if (Date.now() - attempts.lastAttempt > socialConfig.session.lockoutDurationMinutes * 60 * 1000) {
        loginAttempts.set(ip, { count: 1, lastAttempt: Date.now() });
        return true;
    }
    
    if (attempts.count >= socialConfig.session.maxLoginAttempts) {
        return false;
    }
    
    attempts.count++;
    attempts.lastAttempt = Date.now();
    loginAttempts.set(ip, attempts);
    return true;
}

function getAuthUrl(provider, state = '') {
    const providerConfig = socialConfig.providers[provider];
    if (!providerConfig || !socialConfig.enabledProviders.includes(provider)) {
        throw new Error('不支持的登录方式');
    }
    
    const params = {
        client_id: providerConfig.clientId,
        redirect_uri: providerConfig.redirectUri,
        response_type: 'code',
        scope: getScope(provider),
        state: state || Math.random().toString(36).substring(2, 15)
    };
    
    if (provider === 'wechat') {
        params.appid = params.client_id;
        params.redirect_uri = encodeURIComponent(params.redirect_uri);
        params.response_type = 'code';
        return `${providerConfig.authUrl}?${querystring.stringify(params)}#wechat_redirect`;
    }
    
    return `${providerConfig.authUrl}?${querystring.stringify(params)}`;
}

function getScope(provider) {
    switch (provider) {
        case 'wechat':
            return 'snsapi_login';
        case 'qq':
            return 'get_user_info';
        case 'weibo':
            return 'email,statuses_to_me_read';
        case 'google':
            return 'openid email profile';
        case 'facebook':
            return 'public_profile email';
        default:
            return '';
    }
}

module.exports = {
    getAccessToken,
    getUserInfo,
    normalizeUserInfo,
    createSession,
    validateToken,
    refreshSession,
    invalidateSession,
    checkLoginAttempts,
    getAuthUrl,
    generateToken
};