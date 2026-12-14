using System;
using System.Windows;

namespace CClight.UI
{
    public static class ThemeManager
    {
        private static bool _isDark;

        public static bool IsDark
        {
            get { return _isDark; }
        }

        public static ResourceDictionary LoadThemeDictionary(bool dark)
        {
            var uri = new Uri(
                dark
                    ? "pack://application:,,,/CClight;component/Themes/DarkTheme.xaml"
                    : "pack://application:,,,/CClight;component/Themes/LightTheme.xaml",
                UriKind.Absolute);

            return new ResourceDictionary { Source = uri };
        }

        public static void ApplyTheme(bool dark)
        {
            _isDark = dark;
            var app = Application.Current;
            if (app == null) return;

            var newDict = LoadThemeDictionary(dark);
            var merged = app.Resources.MergedDictionaries;
            if (merged.Count > 0)
            {
                merged[0] = newDict;
            }
            else
            {
                merged.Add(newDict);
            }
        }
    }
}
