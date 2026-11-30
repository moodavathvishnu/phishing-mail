import React, { createContext, useContext, useState } from 'react';
const DEFAULT_PREFERENCES = {
    protectionLevel: 'standard',
    highlightLinks: true,
    warnLookalikeSenders: true,
    showSafeBadges: true,
    hideRiskScores: false,
    hideRiskWarnings: false,
    hideSafetyDetailsByDefault: false,
};
const STORAGE_KEY = 'email_safety_preferences_v2';
const PreferencesContext = createContext(undefined);
export const PreferencesProvider = ({ children }) => {
    const [preferences, setPreferences] = useState(() => {
        try {
            const stored = localStorage.getItem(STORAGE_KEY);
            if (stored) {
                return { ...DEFAULT_PREFERENCES, ...JSON.parse(stored) };
            }
        }
        catch (e) {
            console.warn('Could not parse stored preferences', e);
        }
        return DEFAULT_PREFERENCES;
    });
    const updatePreferences = (newPrefs) => {
        setPreferences((prev) => {
            const updated = { ...prev, ...newPrefs };
            try {
                localStorage.setItem(STORAGE_KEY, JSON.stringify(updated));
            }
            catch (e) {
                console.error('Failed to save preferences to localStorage', e);
            }
            return updated;
        });
    };
    const resetPreferences = () => {
        setPreferences(DEFAULT_PREFERENCES);
        try {
            localStorage.setItem(STORAGE_KEY, JSON.stringify(DEFAULT_PREFERENCES));
        }
        catch (e) {
            console.error('Failed to reset preferences', e);
        }
    };
    return (<PreferencesContext.Provider value={{ preferences, updatePreferences, resetPreferences }}>
      {children}
    </PreferencesContext.Provider>);
};
export const usePreferences = () => {
    const context = useContext(PreferencesContext);
    if (!context) {
        throw new Error('usePreferences must be used within a PreferencesProvider');
    }
    return context;
};
