const path = require('path');
const fs = require('fs');

const dataDir = path.join(__dirname, '../data');
const userBindingsPath = path.join(dataDir, 'social-bindings.json');

if (!fs.existsSync(dataDir)) {
    fs.mkdirSync(dataDir, { recursive: true });
}

let userBindings = loadUserBindings();

function loadUserBindings() {
    if (fs.existsSync(userBindingsPath)) {
        try {
            return JSON.parse(fs.readFileSync(userBindingsPath, 'utf8'));
        } catch {
            return {};
        }
    }
    return {};
}

function saveUserBindings() {
    try {
        fs.writeFileSync(userBindingsPath, JSON.stringify(userBindings, null, 2));
        return true;
    } catch (error) {
        console.error('[用户绑定] 保存失败:', error.message);
        return false;
    }
}

function bindSocialAccount(localUserId, provider, providerId, extraData = {}) {
    if (!localUserId || !provider || !providerId) {
        throw new Error('缺少必要参数');
    }
    
    const bindingKey = `${provider}:${providerId}`;
    
    userBindings[bindingKey] = {
        localUserId,
        provider,
        providerId,
        extraData,
        createdAt: Date.now(),
        updatedAt: Date.now()
    };
    
    saveUserBindings();
    return userBindings[bindingKey];
}

function unbindSocialAccount(provider, providerId) {
    const bindingKey = `${provider}:${providerId}`;
    
    if (userBindings[bindingKey]) {
        delete userBindings[bindingKey];
        saveUserBindings();
        return true;
    }
    return false;
}

function getBindingByProvider(provider, providerId) {
    const bindingKey = `${provider}:${providerId}`;
    return userBindings[bindingKey] || null;
}

function getBindingsByLocalUser(localUserId) {
    return Object.values(userBindings).filter(b => b.localUserId === localUserId);
}

function hasBinding(localUserId, provider) {
    return Object.values(userBindings).some(
        b => b.localUserId === localUserId && b.provider === provider
    );
}

function mergeUserProfiles(localUser, socialUserInfo) {
    if (!localUser.profile) {
        localUser.profile = {};
    }
    
    if (socialUserInfo.avatar && !localUser.profile.avatar) {
        localUser.profile.avatar = socialUserInfo.avatar;
    }
    if (socialUserInfo.nickname && !localUser.profile.nickname) {
        localUser.profile.nickname = socialUserInfo.nickname;
    }
    if (socialUserInfo.email && !localUser.profile.email) {
        localUser.profile.email = socialUserInfo.email;
    }
    if (socialUserInfo.gender && !localUser.profile.gender) {
        localUser.profile.gender = socialUserInfo.gender;
    }
    
    localUser.profile.socialId = socialUserInfo.providerId;
    localUser.profile.socialProvider = socialUserInfo.provider;
    
    return localUser;
}

function generateUniqueUsername(baseUsername) {
    let username = baseUsername;
    let counter = 1;
    
    while (true) {
        const exists = Object.values(userBindings).some(b => {
            return b.extraData.username === username;
        });
        
        if (!exists) {
            return username;
        }
        
        username = `${baseUsername}_${counter}`;
        counter++;
    }
}

function getSocialUserStats(localUserId) {
    const bindings = getBindingsByLocalUser(localUserId);
    return {
        totalBindings: bindings.length,
        providers: bindings.map(b => b.provider),
        firstBinding: bindings.length > 0 ? bindings[0].createdAt : null,
        lastBinding: bindings.length > 0 ? bindings[bindings.length - 1].updatedAt : null
    };
}

module.exports = {
    bindSocialAccount,
    unbindSocialAccount,
    getBindingByProvider,
    getBindingsByLocalUser,
    hasBinding,
    mergeUserProfiles,
    generateUniqueUsername,
    getSocialUserStats,
    userBindings
};