package cache

import (
	"crypto/md5"
	"encoding/hex"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type CacheManager struct {
	basePath string
	locks    sync.Map
}

var GlobalManager *CacheManager

func Init(basePath string) {
	GlobalManager = &CacheManager{
		basePath: filepath.Join(basePath, "cache"),
	}
	os.MkdirAll(GlobalManager.basePath, 0o700)
	// Cache bodies are fetched subscriptions and hold credentials. MkdirAll
	// leaves the mode of an existing directory alone, so tighten it here.
	if err := os.Chmod(GlobalManager.basePath, 0o700); err != nil {
		log.Printf("[cache.Init] failed to make the cache directory owner-only: %v", err)
	}
	entries, err := os.ReadDir(GlobalManager.basePath)
	if err != nil {
		log.Printf("[cache.Init] failed to read the cache directory: %v", err)
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			continue
		}
		if err := os.Chmod(filepath.Join(GlobalManager.basePath, entry.Name()), 0o600); err != nil {
			log.Printf("[cache.Init] failed to make cache entry %s owner-only: %v", entry.Name(), err)
		}
	}
}

func (cm *CacheManager) getLock(key string) *sync.RWMutex {
	lock, _ := cm.locks.LoadOrStore(key, &sync.RWMutex{})
	return lock.(*sync.RWMutex)
}

func (cm *CacheManager) GetKey(url string) string {
	hash := md5.Sum([]byte(url))
	return hex.EncodeToString(hash[:])
}

func (cm *CacheManager) Get(key string, ttl int) ([]byte, bool) {
	lock := cm.getLock(key)
	lock.RLock()
	defer lock.RUnlock()

	path := filepath.Join(cm.basePath, key)
	info, err := os.Stat(path)
	if err != nil {
		return nil, false
	}

	if time.Since(info.ModTime()).Seconds() > float64(ttl) {
		return nil, false
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}

	return data, true
}

func (cm *CacheManager) GetStale(key string) ([]byte, bool) {
	lock := cm.getLock(key)
	lock.RLock()
	defer lock.RUnlock()

	path := filepath.Join(cm.basePath, key)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	return data, true
}

func (cm *CacheManager) Set(key string, data []byte) error {
	lock := cm.getLock(key)
	lock.Lock()
	defer lock.Unlock()

	path := filepath.Join(cm.basePath, key)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return err
	}
	// WriteFile keeps the mode of an existing file.
	return os.Chmod(path, 0o600)
}

func (cm *CacheManager) Flush() error {
	dir, err := os.ReadDir(cm.basePath)
	if err != nil {
		return err
	}
	for _, d := range dir {
		os.RemoveAll(filepath.Join(cm.basePath, d.Name()))
	}
	return nil
}
