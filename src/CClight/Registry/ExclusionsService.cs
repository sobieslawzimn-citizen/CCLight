using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using CClight.Core;

namespace CClight.Registry
{
    [DataContract]
    public sealed class ExclusionConfig
    {
        [DataMember(Name = "keyPaths")]
        public List<string> KeyPaths { get; set; } = new List<string>();

        [DataMember(Name = "keywords")]
        public List<string> Keywords { get; set; } = new List<string>();
    }

    /// <summary>
    /// Manages user-defined registry exclusions stored in portable exclusions.json.
    /// </summary>
    public sealed class ExclusionsService
    {
        private readonly string _filePath;
        private ExclusionConfig _config;

        public ExclusionsService(string filePath = null)
        {
            _filePath = string.IsNullOrWhiteSpace(filePath) ? AppPaths.ExclusionsFilePath : filePath;
            Load();
        }

        public IReadOnlyList<string> KeyPaths
        {
            get { return _config.KeyPaths; }
        }

        public IReadOnlyList<string> Keywords
        {
            get { return _config.Keywords; }
        }

        public void Load()
        {
            if (!File.Exists(_filePath))
            {
                _config = new ExclusionConfig();
                return;
            }

            try
            {
                using (var stream = File.OpenRead(_filePath))
                {
                    var serializer = new DataContractJsonSerializer(typeof(ExclusionConfig));
                    var loaded = serializer.ReadObject(stream) as ExclusionConfig;
                    _config = loaded ?? new ExclusionConfig();
                    if (_config.KeyPaths == null) _config.KeyPaths = new List<string>();
                    if (_config.Keywords == null) _config.Keywords = new List<string>();
                }
            }
            catch
            {
                _config = new ExclusionConfig();
            }
        }

        public void Save()
        {
            string dir = Path.GetDirectoryName(_filePath);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
            {
                Directory.CreateDirectory(dir);
            }

            using (var stream = File.Create(_filePath))
            {
                var serializer = new DataContractJsonSerializer(typeof(ExclusionConfig));
                serializer.WriteObject(stream, _config);
            }
        }

        public bool IsExcluded(string keyPath, string valueName, string valueData)
        {
            if (!string.IsNullOrWhiteSpace(keyPath))
            {
                foreach (string excludedPath in _config.KeyPaths)
                {
                    if (string.IsNullOrWhiteSpace(excludedPath))
                    {
                        continue;
                    }

                    if (keyPath.IndexOf(excludedPath.Trim(), StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        return true;
                    }
                }
            }

            foreach (string keyword in _config.Keywords)
            {
                if (string.IsNullOrWhiteSpace(keyword))
                {
                    continue;
                }

                string trimmed = keyword.Trim();
                if ((!string.IsNullOrEmpty(keyPath) && keyPath.IndexOf(trimmed, StringComparison.OrdinalIgnoreCase) >= 0) ||
                    (!string.IsNullOrEmpty(valueName) && valueName.IndexOf(trimmed, StringComparison.OrdinalIgnoreCase) >= 0) ||
                    (!string.IsNullOrEmpty(valueData) && valueData.IndexOf(trimmed, StringComparison.OrdinalIgnoreCase) >= 0))
                {
                    return true;
                }
            }

            return false;
        }

        public bool AddKeyPath(string keyPath)
        {
            if (string.IsNullOrWhiteSpace(keyPath))
            {
                return false;
            }

            string trimmed = keyPath.Trim();
            foreach (string existing in _config.KeyPaths)
            {
                if (string.Equals(existing, trimmed, StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
            }

            _config.KeyPaths.Add(trimmed);
            Save();
            return true;
        }

        public bool AddKeyword(string keyword)
        {
            if (string.IsNullOrWhiteSpace(keyword))
            {
                return false;
            }

            string trimmed = keyword.Trim();
            foreach (string existing in _config.Keywords)
            {
                if (string.Equals(existing, trimmed, StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
            }

            _config.Keywords.Add(trimmed);
            Save();
            return true;
        }

        public void RemoveKeyPath(string keyPath)
        {
            _config.KeyPaths.RemoveAll(k => string.Equals(k, keyPath, StringComparison.OrdinalIgnoreCase));
            Save();
        }

        public void RemoveKeyword(string keyword)
        {
            _config.Keywords.RemoveAll(k => string.Equals(k, keyword, StringComparison.OrdinalIgnoreCase));
            Save();
        }
    }
}
