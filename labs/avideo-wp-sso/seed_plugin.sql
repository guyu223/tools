DELETE FROM plugins WHERE dirName = 'LoginWordPress' OR uuid = 'wp-8c31-4f15-a355-48715fac13f3';
INSERT INTO plugins (uuid, status, created, modified, object_data, name, dirName, pluginversion)
VALUES ('wp-8c31-4f15-a355-48715fac13f3', 'active', NOW(), NOW(),
        '{"customWordPressSite":"http://__HOST__:18080/","customWordPressSiteSavePassword":true,"customWordPressSiteIfLoginFailTryDatabase":false}',
        'LoginWordPress', 'LoginWordPress', '1.0');
SELECT id, uuid, status, dirName, object_data FROM plugins WHERE dirName = 'LoginWordPress';
