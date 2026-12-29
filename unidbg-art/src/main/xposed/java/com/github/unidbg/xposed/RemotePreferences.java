package com.github.unidbg.xposed;

import java.io.File;

import de.robv.android.xposed.XSharedPreferences;

/**
 * They come from a file, as the app of the module does not run and change them.
 */
final class RemotePreferences extends XSharedPreferences {
	RemotePreferences(File file) {
		super(file);
	}

	@Override
	public void registerOnSharedPreferenceChangeListener(OnSharedPreferenceChangeListener listener) {
	}

	@Override
	public void unregisterOnSharedPreferenceChangeListener(OnSharedPreferenceChangeListener listener) {
	}
}
