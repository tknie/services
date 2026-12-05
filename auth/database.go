package auth

import (
	"errors"
	"os"
	"strings"

	"github.com/tknie/flynn"
	"github.com/tknie/log"
)

type authDatabase struct {
	layer  string
	URL    string
	query  string
	enable bool
}

var listAuthDatabase = make([]*authDatabase, 0)

// RegisterTargetForAuth register principal hooks
func RegisterTargetForAuth(layer, URL, query string) {
	log.Log.Debugf("Register auth databases: %s/%s", layer, URL)
	log.Log.Debugf("Query %s", query)
	listAuthDatabase = append(listAuthDatabase, &authDatabase{layer, URL, query, true})
}

// RegisterDatabaseForAuth register principal hooks
func RegisterDatabaseForAuth(layer, URL, query string) {
	log.Log.Debugf("Register auth databases: %s/%s", layer, URL)
	listAuthDatabase = append(listAuthDatabase, &authDatabase{layer, URL, query, true})
}

// callDatabaseAuthenticate authenticate user and password to database
func callDatabaseAuthenticate(dbName, userName, passwd string) error {
	log.Log.Debugf("Check %d auth databases", len(listAuthDatabase))
	for _, ad := range listAuthDatabase {
		adaptURL := os.ExpandEnv(ad.URL)
		if userName != "" {
			adaptURL = strings.Replace(adaptURL, "<user>", userName, -1)
		}
		if passwd != "" {
			adaptURL = strings.Replace(adaptURL, "<password>", passwd, -1)
		}
		if dbName != "" {
			adaptURL = strings.Replace(adaptURL, "<database>", dbName, -1)
		}
		err := ad.check(adaptURL)
		if err == nil {
			return nil
		}
		log.Log.Errorf("Error authenticate to %s -> %v\n", dbName, err)
	}
	return errors.New("password authentication failed for user")
}

// check create short test database connection
func (adb *authDatabase) check(URL string) error {
	log.Log.Debugf("Check on layer %s: %s", adb.layer, URL)
	id, err := flynn.Handle(adb.layer, URL)
	if err != nil {
		return err
	}
	defer id.Close()

	_, err = id.BatchSelect(adb.query)
	if err != nil {
		return err
	}

	return nil
}
