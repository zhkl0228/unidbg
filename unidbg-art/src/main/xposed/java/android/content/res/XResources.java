package android.content.res;

import android.util.DisplayMetrics;

/**
 * Those of an app whose resources a module can replace. There are none here: this is only the type
 * that modules know.
 */
public class XResources extends Resources {
	private XResources(AssetManager assets, DisplayMetrics metrics, Configuration config) {
		super(assets, metrics, config);
	}
}
