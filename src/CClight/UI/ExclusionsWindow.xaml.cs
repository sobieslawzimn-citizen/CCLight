using System.Windows;
using CClight.Registry;

namespace CClight.UI
{
    public partial class ExclusionsWindow : Window
    {
        private readonly ExclusionsService _service;

        public ExclusionsWindow(ExclusionsService service)
        {
            InitializeComponent();
            _service = service;
            RefreshLists();
        }

        private void RefreshLists()
        {
            KeyPathsList.ItemsSource = null;
            KeyPathsList.ItemsSource = _service.KeyPaths;
            KeywordsList.ItemsSource = null;
            KeywordsList.ItemsSource = _service.Keywords;
        }

        private void AddKeyPath_Click(object sender, RoutedEventArgs e)
        {
            if (_service.AddKeyPath(KeyPathInput.Text))
            {
                KeyPathInput.Clear();
                RefreshLists();
            }
        }

        private void RemoveKeyPath_Click(object sender, RoutedEventArgs e)
        {
            string selected = KeyPathsList.SelectedItem as string;
            if (!string.IsNullOrEmpty(selected))
            {
                _service.RemoveKeyPath(selected);
                RefreshLists();
            }
        }

        private void AddKeyword_Click(object sender, RoutedEventArgs e)
        {
            if (_service.AddKeyword(KeywordInput.Text))
            {
                KeywordInput.Clear();
                RefreshLists();
            }
        }

        private void RemoveKeyword_Click(object sender, RoutedEventArgs e)
        {
            string selected = KeywordsList.SelectedItem as string;
            if (!string.IsNullOrEmpty(selected))
            {
                _service.RemoveKeyword(selected);
                RefreshLists();
            }
        }

        private void Close_Click(object sender, RoutedEventArgs e)
        {
            Close();
        }
    }
}
