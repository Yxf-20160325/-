const path = require('path');
const fs = require('fs');

const configPath = path.join(__dirname, 'social-auth-config.json');

let socialConfig = {
    enabledProviders: ['wechat', 'qq', 'weibo', 'google', 'facebook'],
    
    providers: {
        wechat: {
            clientId: process.env.WECHAT_APP_ID || '',
            clientSecret: process.env.WECHAT_APP_SECRET || '',
            redirectUri: process.env.WECHAT_REDIRECT_URI || '',
            authUrl: 'https://open.weixin.qq.com/connect/qrconnect',
            tokenUrl: 'https://api.weixin.qq.com/sns/oauth2/access_token',
            userInfoUrl: 'https://api.weixin.qq.com/sns/userinfo'
        },
        qq: {
            clientId: process.env.QQ_APP_ID || '',
            clientSecret: process.env.QQ_APP_KEY || '',
            redirectUri: process.env.QQ_REDIRECT_URI || '',
            authUrl: 'https://graph.qq.com/oauth2.0/authorize',
            tokenUrl: 'https://graph.qq.com/oauth2.0/token',
            userInfoUrl: 'https://graph.qq.com/user/get_user_info'
        },
        weibo: {
            clientId: process.env.WEIBO_APP_KEY || '',
            clientSecret: process.env.WEIBO_APP_SECRET || '',
            redirectUri: process.env.WEIBO_REDIRECT_URI || '',
            authUrl: 'https://api.weibo.com/oauth2/authorize',
            tokenUrl: 'https://api.weibo.com/oauth2/access_token',
            userInfoUrl: 'https://api.weibo.com/2/users/show.json'
        },
        google: {
            clientId: process.env.GOOGLE_CLIENT_ID || '',
            clientSecret: process.env.GOOGLE_CLIENT_SECRET || '',
            redirectUri: process.env.GOOGLE_REDIRECT_URI || '',
            authUrl: 'https://accounts.google.com/o/oauth2/v2/auth',
            tokenUrl: 'https://oauth2.googleapis.com/token',
            userInfoUrl: 'https://www.googleapis.com/oauth2/v3/userinfo'
        },
        facebook: {
            clientId: process.env.FACEBOOK_APP_ID || '',
            clientSecret: process.env.FACEBOOK_APP_SECRET || '',
            redirectUri: process.env.FACEBOOK_REDIRECT_URI || '',
            authUrl: 'https://www.facebook.com/v18.0/dialog/oauth',
            tokenUrl: 'https://graph.facebook.com/v18.0/oauth/access_token',
            userInfoUrl: 'https://graph.facebook.com/me'
        }
    },
    
    session: {
        tokenExpireHours: 24,
        refreshTokenExpireDays: 30,
        maxLoginAttempts: 5,
        lockoutDurationMinutes: 15
    },
    
    security: {
        enableCsrf: true,
        allowedOrigins: [],
        requireEmailVerification: false
    }
};

if (fs.existsSync(configPath)) {
    try {
        const customConfig = JSON.parse(fs.readFileSync(configPath, 'utf8'));
        socialConfig = { ...socialConfig, ...customConfig };
    } catch (error) {
        console.warn('[社交媒体配置] 配置文件解析失败:', error.message);
    }
}

module.exports = socialConfig;