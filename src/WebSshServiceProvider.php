<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh;

use App\View\Components\Device\PageTabs;
use Illuminate\Support\ServiceProvider;
use LibreNMS\Interfaces\Plugins\Hooks\MenuEntryHook;
use LibreNMS\Interfaces\Plugins\PluginManagerInterface;
use LibreNMS\Plugins\WebSsh\Console\ImportAuditJsonlCommand;
use LibreNMS\Plugins\WebSsh\Console\PruneAuditCommand;
use LibreNMS\Plugins\WebSsh\Console\RekeyVaultCommand;
use LibreNMS\Plugins\WebSsh\Hooks\WebSshAuditMenu;
use LibreNMS\Plugins\WebSsh\Hooks\WebSshBulkMenu;
use LibreNMS\Plugins\WebSsh\Hooks\WebSshSettingsMenu;
use LibreNMS\Plugins\WebSsh\Hooks\WebSshWorkspaceMenu;
use LibreNMS\Plugins\WebSsh\Tabs\WebSshTab;

final class WebSshServiceProvider extends ServiceProvider
{
    public const NAME = 'webssh';

    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../config/webssh.php', self::NAME);
    }

    public function boot(PluginManagerInterface $plugins): void
    {
        $this->loadViewsFrom(__DIR__.'/../resources/views', self::NAME);
        // LibreNMS resolves device.tabs.{slug} un-namespaced.
        $this->app['view']->addLocation(__DIR__.'/../resources/views');
        $this->loadRoutesFrom(__DIR__.'/../routes/web.php');
        $this->loadMigrationsFrom(__DIR__.'/../database/migrations');

        if ($this->app->runningInConsole()) {
            $this->commands([ImportAuditJsonlCommand::class, PruneAuditCommand::class, RekeyVaultCommand::class]);
        }

        if (config('webssh.device_tab', true) && class_exists(PageTabs::class) && $plugins->pluginEnabled(self::NAME)) {
            self::registerDeviceTab();
        }

        if (class_exists(\App\Plugins\Hooks\MenuEntryHook::class) && interface_exists(MenuEntryHook::class)) {
            $plugins->publishHook(self::NAME, MenuEntryHook::class, WebSshWorkspaceMenu::class);
            $plugins->publishHook(self::NAME, MenuEntryHook::class, WebSshAuditMenu::class);
            $plugins->publishHook(self::NAME, MenuEntryHook::class, WebSshBulkMenu::class);
            $plugins->publishHook(self::NAME, MenuEntryHook::class, WebSshSettingsMenu::class);
        }
    }

    /** Insert the SSH tab immediately before Notes in LibreNMS 26.x. */
    public static function registerDeviceTab(): void
    {
        if (! property_exists(PageTabs::class, 'tabsClasses')) {
            return;
        }
        $tabs = PageTabs::$tabsClasses;
        if (isset($tabs['webssh'])) {
            return;
        }
        $updated = [];
        $inserted = false;
        foreach ($tabs as $slug => $controller) {
            if ($slug === 'notes') {
                $updated['webssh'] = WebSshTab::class;
                $inserted = true;
            }
            $updated[$slug] = $controller;
        }
        if (! $inserted) {
            $updated['webssh'] = WebSshTab::class;
        }
        PageTabs::$tabsClasses = $updated;
    }

    public static function isEnabled(?PluginManagerInterface $plugins = null): bool
    {
        if ($plugins !== null) {
            return $plugins->pluginEnabled(self::NAME);
        }
        if (class_exists(\Illuminate\Container\Container::class) && interface_exists(PluginManagerInterface::class)) {
            $container = \Illuminate\Container\Container::getInstance();
            if ($container->bound(PluginManagerInterface::class)) {
                return $container->make(PluginManagerInterface::class)->pluginEnabled(self::NAME);
            }
        }

        return true;
    }
}
