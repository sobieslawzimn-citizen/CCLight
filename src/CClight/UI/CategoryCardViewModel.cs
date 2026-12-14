using System.ComponentModel;
using CClight.Core;
using CClight.Junk;

namespace CClight.UI
{
    public sealed class CategoryCardViewModel : INotifyPropertyChanged
    {
        private bool _isEnabled;
        private int _itemCount;
        private long _totalBytes;
        private bool _hasScanned;

        public string Id { get; set; }
        public string GroupName { get; set; }
        public string Title { get; set; }
        public string Description { get; set; }
        public CleaningTier Tier { get; set; }
        public bool ShowSize { get; set; }

        public bool IsLocked
        {
            get { return !FeatureFlags.IsTierAllowed(Tier); }
        }

        public bool IsEnabled
        {
            get { return !IsLocked && _isEnabled; }
            set
            {
                if (IsLocked) return;
                if (_isEnabled != value)
                {
                    _isEnabled = value;
                    OnPropertyChanged("IsEnabled");
                }
            }
        }

        public int ItemCount
        {
            get { return _itemCount; }
            set
            {
                if (_itemCount != value)
                {
                    _itemCount = value;
                    OnPropertyChanged("ItemCount");
                    OnPropertyChanged("SummaryText");
                }
            }
        }

        public long TotalBytes
        {
            get { return _totalBytes; }
            set
            {
                if (_totalBytes != value)
                {
                    _totalBytes = value;
                    OnPropertyChanged("TotalBytes");
                    OnPropertyChanged("SummaryText");
                }
            }
        }

        public bool HasScanned
        {
            get { return _hasScanned; }
            set
            {
                if (_hasScanned != value)
                {
                    _hasScanned = value;
                    OnPropertyChanged("HasScanned");
                    OnPropertyChanged("SummaryText");
                }
            }
        }

        public string SummaryText
        {
            get
            {
                if (IsLocked)
                {
                    return "Zablokowane (Intermediate)";
                }

                if (!HasScanned)
                {
                    return "Oczekuje na skan";
                }

                if (ShowSize)
                {
                    return string.Format("{0} elem. • {1}", ItemCount, JunkFinding.FormatBytes(TotalBytes));
                }

                return string.Format("{0} wpisów", ItemCount);
            }
        }

        public event PropertyChangedEventHandler PropertyChanged;

        private void OnPropertyChanged(string propName)
        {
            var handler = PropertyChanged;
            if (handler != null)
            {
                handler(this, new PropertyChangedEventArgs(propName));
            }
        }
    }
}
